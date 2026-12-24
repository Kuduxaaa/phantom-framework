/**
 * Deleting requests from the history.
 *
 * Every path (row menu, bulk bar, Delete key, request panel) asks first:
 * `ask` holds the ids until the in-place confirmation is accepted, and
 * nothing is deleted without it. The backend deletes the flows with their
 * annotations and WebSocket messages and announces `proxy.flows.deleted`;
 * that event, from this window or another, removes the rows from the
 * live history, the filtered list, the comparer slots and the open
 * request, which moves to the next row.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { realtime } from '@/api/realtime'
import { proxyApi } from '@/api/resources'
import { useComparerStore } from './comparer'
import { useHistoryStore } from './history'
import { useProxyStore } from './proxy'
import { useUiStore } from './ui'
import { useVaultsStore } from './vaults'
import { nextAfterDelete, requestCount, withKept, withoutIds } from '@/utils/flowDelete'

export const useFlowDeleteStore = defineStore('flowDelete', () => {
  const proxy = useProxyStore()
  const history = useHistoryStore()
  const comparer = useComparerStore()
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const pending = ref<number[] | null>(null)
  const busy = ref<boolean>(false)

  const label = computed<string>(() => requestCount(pending.value?.length ?? 0))

  /**
   * Ask to delete these requests; the confirmation bar shows.
   */
  function ask(ids: number[]): void {
    if (ids.length) {
      pending.value = [...new Set(ids)]
    }
  }

  function cancel(): void {
    if (!busy.value) {
      pending.value = null
    }
  }

  /**
   * Delete the pending requests on the backend.
   */
  async function confirm(): Promise<void> {
    const ids = pending.value
    const vaultId = vaults.activeId

    if (!ids || vaultId === null || busy.value) {
      return
    }

    busy.value = true

    try {
      const result = ids.length === 1 ? await proxyApi.deleteFlow(vaultId, ids[0]!) : await proxyApi.deleteFlows(vaultId, ids)

      forget(result.ids)
      ui.notify(withKept(`Deleted ${requestCount(result.deleted)}`, result.kept.length))
      pending.value = null
    } catch (error) {
      ui.fail(error)
    } finally {
      busy.value = false
    }
  }

  /**
   * Remove deleted requests from everything that shows them.
   */
  function forget(ids: number[]): void {
    const removed = new Set(ids)

    if (!removed.size) {
      return
    }

    const next = nextAfterDelete(history.rows.map((row) => row.id), removed, proxy.selectedId)

    proxy.items = withoutIds(proxy.items, removed)
    history.remove(removed)

    comparer.forgetFlows(removed)

    if (next !== proxy.selectedId) {
      if (next === null) {
        proxy.clearSelection()
      } else {
        proxy.select(next).catch(ui.fail)
      }
    }

    if (pending.value?.some((id) => removed.has(id))) {
      const left = pending.value.filter((id) => !removed.has(id))

      pending.value = left.length ? left : null
    }

    void refreshHosts()
  }

  async function refreshHosts(): Promise<void> {
    const vaultId = vaults.activeId

    if (vaultId !== null) {
      proxy.hosts = await proxyApi.hosts(vaultId)
    }
  }

  realtime.on('proxy.flows.deleted', (message) => {
    if (message.vault_id === vaults.activeId) {
      forget(((message.data as { ids?: number[] }).ids) ?? [])
    }
  })

  return { pending, busy, label, ask, cancel, confirm }
})
