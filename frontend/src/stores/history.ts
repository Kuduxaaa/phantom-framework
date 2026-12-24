/**
 * The rows the HTTP history table shows.
 *
 * Without filters the table shows the live history kept by the proxy
 * store. A sort the backend can apply (`utils/historySort`) counts as a
 * filter: rows then come from sorted keyset pages. With filters the backend evaluates them (`GET /flows` with the
 * filter parameters and keyset pages), so every match is found, not only
 * those among loaded rows. New captures join a filtered list when they
 * match it. When a scope change re-flags stored history
 * (`proxy.rescoped`), or flows are imported (`proxy.imported`) or pruned
 * (`proxy.pruned`), the rows reload with the current filters. Captures
 * join in batches, like the unfiltered history.
 */

import { defineStore } from 'pinia'
import { computed, ref, toRaw, watch } from 'vue'
import type { WsClosedEvent } from '@/api/websocketTypes'
import { toProxyEntry } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { onBatched } from '@/api/realtimeBatch'
import { proxyApi, type FlowQuery } from '@/api/resources'
import type { FlowSummary } from '@/api/types'
import type { ProxyEntry } from '@/types'
import { withoutIds } from '@/utils/flowDelete'
import { prependFlows } from '@/utils/flowMerge'
import { isFiltered, queryKey } from '@/utils/historyQuery'
import { nextPage } from '@/utils/historySort'
import { useProxyStore } from './proxy'
import { useVaultsStore } from './vaults'

const PAGE_SIZE = 200

export const useHistoryStore = defineStore('history', () => {
  const proxy = useProxyStore()
  const vaults = useVaultsStore()

  const query = ref<FlowQuery>({})
  const own = ref<ProxyEntry[]>([])
  const ownLoading = ref<boolean>(false)
  const ownExhausted = ref<boolean>(false)
  const error = ref<string | null>(null)

  const filtered = computed<boolean>(() => isFiltered(query.value))
  const rows = computed<ProxyEntry[]>(() => (filtered.value ? own.value : proxy.items))
  const loading = computed<boolean>(() => (filtered.value ? ownLoading.value : proxy.loading))
  const exhausted = computed<boolean>(() => (filtered.value ? ownExhausted.value : proxy.exhausted))

  let accepts: (entry: ProxyEntry) => boolean = () => false
  let seq = 0

  /**
   * Show the rows matching `next`; `accept` decides whether a new capture
   * joins the list while it is filtered.
   */
  async function apply(next: FlowQuery, accept: (entry: ProxyEntry) => boolean, force = false): Promise<void> {
    accepts = accept

    if (!force && queryKey(next) === queryKey(query.value) && (own.value.length || !isFiltered(next))) {
      return
    }

    query.value = next

    if (!isFiltered(next)) {
      own.value = []

      return
    }

    await loadFirst()
  }

  async function loadFirst(): Promise<void> {
    const vaultId = vaults.activeId
    const current = ++seq

    if (vaultId === null) {
      own.value = []

      return
    }

    ownLoading.value = true

    try {
      const page = await proxyApi.flows(vaultId, { ...query.value, limit: PAGE_SIZE })

      if (current === seq) {
        own.value = page.map(toProxyEntry)
        ownExhausted.value = page.length < PAGE_SIZE
        error.value = null
      }
    } catch (failure) {
      if (current === seq) {
        own.value = []
        error.value = failure instanceof Error ? failure.message : String(failure)
      }
    } finally {
      if (current === seq) {
        ownLoading.value = false
      }
    }
  }

  async function loadOlder(): Promise<void> {
    if (!filtered.value) {
      await proxy.loadOlder()

      return
    }

    const vaultId = vaults.activeId
    const oldest = own.value[own.value.length - 1]

    if (vaultId === null || !oldest || ownExhausted.value || ownLoading.value) {
      return
    }

    const current = seq

    ownLoading.value = true

    try {
      const page = await proxyApi.flows(vaultId, { ...query.value, limit: PAGE_SIZE, ...nextPage(query.value, oldest) })

      if (current === seq) {
        const known = new Set(own.value.map((entry) => entry.id))

        own.value.push(...page.map(toProxyEntry).filter((entry) => !known.has(entry.id)))
        ownExhausted.value = page.length < PAGE_SIZE
      }
    } finally {
      ownLoading.value = false
    }
  }

  /**
   * Update one row's annotation state wherever it is shown.
   */
  function patch(id: number, change: Partial<Pick<ProxyEntry, 'bookmarked' | 'tag_ids' | 'ws'>>): void {
    for (const list of [own.value, proxy.items]) {
      const row = list.find((entry) => entry.id === id)

      if (row) {
        Object.assign(row, change)
      }
    }
  }

  /**
   * Drop deleted requests from the filtered list.
   */
  function remove(removed: ReadonlySet<number>): void {
    own.value = withoutIds(own.value, removed)
  }

  const captures = onBatched<FlowSummary>(realtime, 'proxy.flow', (messages) => {
    if (!filtered.value) {
      return
    }

    const incoming = messages
      .filter((message) => message.vault_id === vaults.activeId)
      .map((message) => toProxyEntry(message.data))
      .filter((entry) => accepts(entry))

    const { rows, added } = prependFlows(toRaw(own.value), incoming)

    if (added.length) {
      own.value = rows
    }
  })

  realtime.on('proxy.cleared', (message) => {
    captures.flush()

    if (message.vault_id === vaults.activeId) {
      own.value = []

      if (filtered.value && (message.data as { kept?: number }).kept) {
        void loadFirst()
      }
    }
  })

  realtime.on('proxy.ws.closed', (message) => {
    const data = message.data as WsClosedEvent
    const row = [...own.value, ...proxy.items].find((entry) => entry.id === data.flow_id)

    if (row?.ws) {
      patch(data.flow_id, { ws: { ...row.ws, ...data, closed_at: new Date().toISOString() } })
    }
  })

  realtime.on('proxy.imported', reloadVault)

  realtime.on('proxy.rescoped', reloadVault)

  realtime.on('proxy.pruned', reloadVault)

  function reloadVault(message: { vault_id?: number | null }): void {
    if (message.vault_id !== vaults.activeId) {
      return
    }

    void proxy.load()

    if (filtered.value) {
      void loadFirst()
    }
  }

  realtime.on('reconnected', () => {
    if (filtered.value) {
      void loadFirst()
    }
  })

  watch(() => vaults.activeId, () => {
    query.value = {}
    own.value = []
  })

  return { query, rows, filtered, loading, exhausted, error, apply, reload: loadFirst, loadOlder, patch, remove }
})
