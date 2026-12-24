/**
 * Proxy store: control of the embedded proxy and HTTP history of the active
 * workspace, streamed live over the realtime channel.
 *
 * `paused` mirrors the real proxy state (not capturing into this workspace means
 * paused). Intercept (hold, edit, forward, drop) is not built yet, so
 * `intercepted` is always empty. Live captures are merged in batches
 * (`api/realtimeBatch`), so a burst of traffic updates the history a few
 * times a second instead of once per request.
 */

import { defineStore } from 'pinia'
import { computed, ref, toRaw, watch } from 'vue'
import { toProxyEntry } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { onBatched } from '@/api/realtimeBatch'
import { proxyApi } from '@/api/resources'
import type { FlowClearResult } from '@/api/proxyTypes'
import type { FlowDetail, FlowSummary, HostSummary, ProxyStatus, ReplayInput } from '@/api/types'
import type { ProxyEntry } from '@/types'
import { countHosts, prependFlows } from '@/utils/flowMerge'
import { useWorkspaceStore } from './workspace'

const PAGE_SIZE = 200
const MAX_ROWS = 5000

export const useProxyStore = defineStore('proxy', () => {
  const workspace = useWorkspaceStore()

  const items = ref<ProxyEntry[]>([])
  const hosts = ref<HostSummary[]>([])
  const selectedId = ref<number | null>(null)
  const detail = ref<FlowDetail | null>(null)
  const status = ref<ProxyStatus | null>(null)
  const loading = ref(false)
  const loadError = ref<string | null>(null)
  const exhausted = ref(false)

  const selected = computed<ProxyEntry | undefined>(() => items.value.find((entry) => entry.id === selectedId.value))
  const intercepted = computed<ProxyEntry[]>(() => [])
  const errors = computed<number>(() => items.value.filter((entry) => entry.status >= 400 || entry.error).length)
  const capturingHere = computed(() => Boolean(status.value?.running))
  const paused = computed<boolean>(() => !capturingHere.value)

  let requestSeq = 0

  async function loadStatus(): Promise<void> {
    status.value = await proxyApi.status()
  }

  /**
   * Reload the newest page of history and the host list.
   *
   * Reloading (after a reconnect) keeps what is shown until fresh data arrives, so a
   * backend restart never leaves an empty history behind.
   */
  async function load(): Promise<void> {
    const seq = ++requestSeq

    if (!workspace.ready) {
      return
    }

    loading.value = true

    try {
      const [page, seen] = await Promise.all([proxyApi.flows({ limit: PAGE_SIZE }), proxyApi.hosts()])

      if (seq === requestSeq) {
        items.value = page.map(toProxyEntry)
        hosts.value = seen
        exhausted.value = page.length < PAGE_SIZE
        loadError.value = null
      }
    } catch (failure) {
      if (seq === requestSeq) {
        loadError.value = failure instanceof Error ? failure.message : String(failure)
      }

      throw failure
    } finally {
      if (seq === requestSeq) {
        loading.value = false
      }
    }
  }

  async function loadOlder(): Promise<void> {
    const oldest = items.value[items.value.length - 1]

    if (!workspace.ready || !oldest || exhausted.value || loading.value) {
      return
    }

    loading.value = true

    try {
      const page = await proxyApi.flows({ limit: PAGE_SIZE, before_id: oldest.id })

      const known = new Set(items.value.map((entry) => entry.id))

      items.value.push(...page.map(toProxyEntry).filter((entry) => !known.has(entry.id)))
      exhausted.value = page.length < PAGE_SIZE
    } finally {
      loading.value = false
    }
  }

  /**
   * Select a flow and load its full request and response.
   */
  async function select(id: number | null): Promise<void> {
    selectedId.value = id

    if (id === null || !workspace.ready) {
      detail.value = null
      return
    }

    const flow = await proxyApi.flow(id)

    if (selectedId.value === id) {
      detail.value = flow
    }
  }

  function clearSelection(): void {
    selectedId.value = null
    detail.value = null
  }

  /**
   * Start capturing, or stop the proxy.
   */
  async function togglePause(): Promise<void> {
    if (capturingHere.value) {
      status.value = await proxyApi.stop()
    } else {
      status.value = await proxyApi.start()
    }
  }

  async function clear(): Promise<FlowClearResult> {
    const result = await proxyApi.clear()

    items.value = []
    hosts.value = []
    clearSelection()

    if (result.kept) {
      await load()
    }

    return result
  }

  function replay(input: ReplayInput): Promise<FlowDetail> {
    return proxyApi.replay(input)
  }

  realtime.on('proxy.status', (m) => {
    status.value = m.data as ProxyStatus
  })

  const captures = onBatched<FlowSummary>(realtime, 'proxy.flow', (messages) => {
    const incoming = messages
      .filter((m) => workspace.ready)
      .map((m) => toProxyEntry(m.data))

    if (!incoming.length) {
      return
    }

    const { rows, added } = prependFlows(toRaw(items.value), incoming, MAX_ROWS)

    if (!added.length) {
      return
    }

    items.value = rows
    countHosts(hosts.value, added.slice().reverse())
  })

  realtime.on('proxy.cleared', (m) => {
    captures.flush()

    items.value = []
    hosts.value = []

    if ((m.data as { kept?: number }).kept) {
      void load()
    }
  })

  realtime.on('reconnected', () => void load())

  watch(() => workspace.ready, load, { immediate: true })

  return {
    items,
    loadError,
    hosts,
    selectedId,
    selected,
    detail,
    status,
    loading,
    exhausted,
    intercepted,
    errors,
    paused,
    capturingHere,
    loadStatus,
    load,
    loadOlder,
    select,
    clearSelection,
    togglePause,
    clear,
    replay,
  }
})
