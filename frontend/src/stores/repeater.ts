/**
 * Repeater tabs of the active workspace, kept by the backend
 * (`docs/guides/repeater.md`): the open tabs in order, recently closed tabs, the
 * active tab with its draft, and the last response shown per tab. A tab
 * that arrives from an agent or another window while none is active is
 * shown at once, not left behind the empty state.
 *
 * Summaries come from the list and from `repeater.updated` events (other
 * windows and agents); a tab's draft text is loaded when it is opened and
 * reloaded on an outside change only while it has no unsaved local edit.
 * `repeater.sent` refreshes the last send and its response.
 */

import { defineStore } from 'pinia'
import { StorageSerializers, useLocalStorage } from '@vueuse/core'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { proxyApi, repeaterApi } from '@/api/resources'
import type { FlowDetail } from '@/api/types'
import type { RepeaterEvent, SendSummary, TabRead, TabSummary } from '@/api/repeaterTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { shownTab } from '@/utils/repeater'

export interface TabResult {
  flow:  FlowDetail | null
  send:  SendSummary | null
  error: string | null
}

export const useRepeaterStore = defineStore('repeater', () => {
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const tabs = ref<TabSummary[]>([])
  const closed = ref<TabSummary[]>([])
  const activeId = ref<number | null>(null)
  const remembered = useLocalStorage<number | null>('phantom.repeater.open', null, { serializer: StorageSerializers.number })
  const details = ref<Record<number, TabRead>>({})
  const results = ref<Record<number, TabResult>>({})
  const dirty = ref<Record<number, boolean>>({})
  const loading = ref<boolean>(false)
  const active = computed<TabSummary | undefined>(() => tabs.value.find((tab) => tab.id === activeId.value))
  const activeDetail = computed<TabRead | undefined>(() => (activeId.value === null ? undefined : details.value[activeId.value]))

  async function load(): Promise<void> {
    tabs.value = []
    closed.value = []
    details.value = {}
    results.value = {}
    activeId.value = null

    if (!workspace.ready) {
      return
    }

    loading.value = true

    try {
      tabs.value = await repeaterApi.tabs()

      const known = tabs.value.find((tab) => tab.id === remembered.value) ?? tabs.value[tabs.value.length - 1]

      await select(known?.id ?? null)
    } catch (error) {
      ui.fail(error)
    } finally {
      loading.value = false
    }
  }

  async function loadClosed(): Promise<void> {
    closed.value = await repeaterApi.tabs(true)
  }

  /**
   * Make a tab active, loading its draft and the response of its last send.
   */
  async function select(id: number | null): Promise<void> {
    activeId.value = id

    if (id === null) {
      return
    }

    remembered.value = id

    if (!details.value[id]) {
      await refreshDetail(id)
    }

    const last = tabs.value.find((tab) => tab.id === id)?.last_send ?? null

    if (last && !results.value[id]) {
      await showSend(id, last)
    }
  }

  async function refreshDetail(id: number): Promise<void> {
    const detail = await repeaterApi.tab(id)

    details.value = { ...details.value, [id]: detail }
    upsert(detail)
  }

  /**
   * Show a send's response in the tab's response card.
   */
  async function showSend(tabId: number, send: SendSummary): Promise<void> {
    let flow: FlowDetail | null = null

    if (send.flow_id !== null) {
      flow = await proxyApi.flow(send.flow_id).catch(() => null)
    }

    results.value = { ...results.value, [tabId]: { flow, send, error: null } }
  }

  function setResult(tabId: number, result: TabResult): void {
    results.value = { ...results.value, [tabId]: result }
  }

  function upsert(summary: TabSummary): void {
    if (summary.closed_at) {
      tabs.value = tabs.value.filter((tab) => tab.id !== summary.id)
      closed.value = [summary, ...closed.value.filter((tab) => tab.id !== summary.id)]

      return
    }

    closed.value = closed.value.filter((tab) => tab.id !== summary.id)

    const index = tabs.value.findIndex((tab) => tab.id === summary.id)
    const next = [...tabs.value]

    if (index >= 0) {
      next[index] = { ...next[index], ...summary }
    } else {
      next.push(summary)
    }

    tabs.value = next.sort((a, b) => a.position - b.position)
  }

  function forget(id: number): void {
    tabs.value = tabs.value.filter((tab) => tab.id !== id)
    closed.value = closed.value.filter((tab) => tab.id !== id)

    const { [id]: _detail, ...restDetails } = details.value
    const { [id]: _result, ...restResults } = results.value

    details.value = restDetails
    results.value = restResults
  }

  function onUpdated(event: RepeaterEvent): void {
    if (event.action === 'reordered' && event.ids) {
      const order = new Map(event.ids.map((id, index) => [id, index]))

      tabs.value = [...tabs.value].sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0))

      return
    }

    for (const id of event.dropped ?? []) {
      forget(id)
    }

    const tab = event.tab as TabSummary | undefined

    if (!tab) {
      return
    }

    if (event.action === 'deleted') {
      forget(tab.id)

      return
    }

    upsert(tab)

    const local = details.value[tab.id]

    if (local && !dirty.value[tab.id] && tab.updated_at !== local.updated_at) {
      void refreshDetail(tab.id).catch(() => undefined)
    }
  }

  realtime.on('repeater.updated', (message) => onUpdated(message.data as RepeaterEvent))

  realtime.on('repeater.sent', (message) => {
    const { tab_id: tabId, send } = message.data as { tab_id: number; send: SendSummary }
    const tab = tabs.value.find((item) => item.id === tabId)

    if (tab) {
      upsert({ ...tab, last_send: send, send_count: tab.send_count + 1, sending: false })
    }

    if (results.value[tabId]?.send?.id !== send.id) {
      void showSend(tabId, send).catch(() => undefined)
    }
  })

  watch(() => workspace.ready, () => void load(), { immediate: true })

  watch([tabs, activeId], () => {
    if (loading.value) {
      return
    }

    const next = shownTab(tabs.value.map((tab) => tab.id), activeId.value)

    if (next !== activeId.value) {
      void select(next).catch(() => undefined)
    }
  })

  return {
    tabs, closed, activeId, details, results, dirty, loading, active, activeDetail, load, loadClosed, select, refreshDetail, showSend, setResult, upsert, forget,
  }
})
