/**
 * Tab operations of the Repeater, all kept by the backend: open (empty,
 * from a captured flow, from raw text), rename, duplicate, close and
 * reopen, reorder, and per-tab settings and note. The store follows the
 * responses and the `repeater.updated` events.
 */

import { nextTick, ref } from 'vue'
import { ApiError } from '@/api/http'
import { repeaterApi } from '@/api/resources'
import type { FlowDetail } from '@/api/types'
import type { TabCreate, TabRead, TabSettings } from '@/api/repeaterTypes'
import { useRepeaterStore } from '@/stores/repeater'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { flowToRaw, moveTab, NEW_REQUEST, nextActive } from '@/utils/repeater'
import { followHost, newRequest, type TargetInput } from '@/utils/repeaterTarget'

const renamingId = ref<number | null>(null)

export function useRepeaterTabs() {
  const store = useRepeaterStore()
  const ui = useUiStore()
  const vaults = useVaultsStore()

  async function adopt(created: TabRead): Promise<TabRead> {
    store.details = { ...store.details, [created.id]: created }
    store.upsert(created)
    await store.select(created.id)

    return created
  }

  async function create(input: TabCreate): Promise<TabRead | null> {
    try {
      return await adopt(await repeaterApi.create(store.requireVault(), input))
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  /**
   * Open a tab with given text, or an empty request to the address of
   * the tab in front or, without one, of the vault's scope.
   */
  function newTab(raw?: string): Promise<TabRead | null> {
    return create(raw === undefined ? newRequest(store.activeDetail, vaults.active?.scope_rules.in ?? []) ?? { raw: NEW_REQUEST } : { raw })
  }

  /**
   * Send a tab somewhere else; a Host header that named the old address
   * follows.
   */
  async function retarget(id: number, target: TargetInput): Promise<void> {
    const detail = store.details[id]

    if (!detail) {
      return
    }

    const raw = followHost(detail, target)

    try {
      const saved = await repeaterApi.update(store.requireVault(), id, { ...target, raw })

      store.details = { ...store.details, [id]: saved }
      store.dirty = { ...store.dirty, [id]: false }
      store.upsert(saved)
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Open a captured flow. The backend copies the stored request; a body it
   * cannot load as text (binary or cut by the capture limit) falls back to
   * the text the interface has, with a note saying what is missing.
   */
  async function openFlow(flow: FlowDetail): Promise<TabRead | null> {
    try {
      return await adopt(await repeaterApi.create(store.requireVault(), { flow_id: flow.id }))
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 422) {
        ui.fail(error)

        return null
      }

      const { raw, note } = flowToRaw(flow)

      return create({ raw, scheme: flow.scheme, host: flow.host, port: flow.port, note })
    }
  }

  async function duplicate(id: number): Promise<void> {
    try {
      await adopt(await repeaterApi.duplicate(store.requireVault(), id))
    } catch (error) {
      ui.fail(error)
    }
  }

  async function close(id: number): Promise<void> {
    const ids = store.tabs.map((tab) => tab.id)

    try {
      store.upsert(await repeaterApi.close(store.requireVault(), id))
      await store.select(nextActive(ids, id, store.activeId))
    } catch (error) {
      ui.fail(error)
    }
  }

  async function reopen(id?: number): Promise<void> {
    try {
      if (id === undefined) {
        await store.loadClosed()
      }

      const target = id ?? store.closed[0]?.id

      if (target === undefined) {
        ui.notify('No recently closed tabs')

        return
      }

      await adopt(await repeaterApi.reopen(store.requireVault(), target))
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Move a tab before another (or to the end) and persist the order.
   */
  async function move(id: number, before: number | null): Promise<void> {
    const ids = moveTab(store.tabs.map((tab) => tab.id), id, before)
    const order = new Map(ids.map((item, index) => [item, index]))

    store.tabs = [...store.tabs].sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0))

    try {
      for (const summary of await repeaterApi.reorder(store.requireVault(), ids)) {
        store.upsert(summary)
      }
    } catch (error) {
      ui.fail(error)
      await store.load()
    }
  }

  async function startRename(id: number): Promise<void> {
    renamingId.value = id

    await nextTick()
    document.querySelector<HTMLInputElement>(`[data-rename="${id}"]`)?.select()
  }

  async function finishRename(id: number, value: string): Promise<void> {
    renamingId.value = null

    const name = value.trim() || null

    if (store.tabs.find((tab) => tab.id === id)?.name === name) {
      return
    }

    await patch(id, { name })
  }

  async function patch(id: number, input: { name?: string | null; note?: string | null; settings?: Partial<TabSettings>; session_profile_id?: number | null }): Promise<void> {
    try {
      const detail = await repeaterApi.update(store.requireVault(), id, input)

      store.details = { ...store.details, [id]: { ...detail, raw: store.details[id]?.raw ?? detail.raw } }
      store.upsert(detail)
    } catch (error) {
      ui.fail(error)
    }
  }

  return { renamingId, newTab, openFlow, create, duplicate, close, reopen, move, startRename, finishRename, patch, retarget }
}
