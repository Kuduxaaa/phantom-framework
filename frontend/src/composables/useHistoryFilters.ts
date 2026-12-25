/**
 * Filters of the HTTP history pane.
 *
 * Search, type (HTTP or WebSocket), method, status and tag filters stay
 * while another proxy tool is open; a link that names a host or a tag
 * starts from them alone. The scope
 * view (all, in scope, bookmarked or a saved view) and the host filter
 * come from the proxy sidebar as getters. The backend evaluates every
 * filter (see `stores/history.ts` and `utils/historyQuery.ts`); the
 * search is debounced so typing does not send a request per key.
 */

import { computed, ref, watch } from 'vue'
import { createGlobalState as createSharedState, watchDebounced } from '@vueuse/core'
import type { HistoryViewQuery } from '@/api/annotationTypes'
import type { FlowKind } from '@/api/websocketTypes'
import { useFlowTablePrefs } from '@/composables/useFlowTablePrefs'
import { useHistoryStore } from '@/stores/history'
import { useWorkspaceStore } from '@/stores/workspace'
import type { HttpMethod, ProxyEntry } from '@/types'
import { sortQuery } from '@/utils/historySort'
import {
  matchesFilters,
  statusFilterIsLocal,
  statusMatches,
  toFlowQuery,
  type HistoryFilters,
  type HistoryScope,
  type StatusClass,
} from '@/utils/historyQuery'

export type { StatusClass } from '@/utils/historyQuery'

export interface HistoryFilterOptions {
  host:         () => string | null
  scope:        () => HistoryScope
  viewQuery:    () => HistoryViewQuery | null
  clearHost:    () => void
}

export const HISTORY_METHODS: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']

export const HISTORY_KINDS: { id: FlowKind; label: string }[] = [
  { id: 'http',      label: 'HTTP' },
  { id: 'websocket', label: 'WebSocket' },
]

export const HISTORY_STATUSES: { id: StatusClass; label: string }[] = [
  { id: '2',     label: '2xx Success' },
  { id: '3',     label: '3xx Redirect' },
  { id: '4',     label: '4xx Client error' },
  { id: '5',     label: '5xx Server error' },
  { id: 'error', label: 'Failed requests' },
]

const SEARCH_DEBOUNCE_MS = 250

/**
 * What History is narrowed to, kept while another proxy tool is open.
 * Another workspace starts without filters.
 */
const useHistoryFilterStore = createSharedState(() => {
  const search = ref<string>('')
  const typed = ref<string>('')
  const methods = ref<Set<string>>(new Set())
  const statuses = ref<Set<StatusClass>>(new Set())
  const tagIds = ref<Set<number>>(new Set())
  const kinds = ref<Set<FlowKind>>(new Set())

  function reset(): void {
    search.value = ''
    typed.value = ''
    methods.value = new Set()
    statuses.value = new Set()
    tagIds.value = new Set()
    kinds.value = new Set()
  }

  const workspace = useWorkspaceStore()

  watch(() => workspace.ready, (ready) => {
    if (!ready) {
      reset()
    }
  })

  return { search, typed, methods, statuses, tagIds, kinds, reset }
})

/**
 * Start History from what a link names (a host, tags, a search) instead
 * of the filters kept from before. A link that names nothing keeps them.
 */
export function openHistoryFrom(link: { host: string | null; tags: number[]; search: string | null }): void {
  if (link.host === null && !link.tags.length && link.search === null) {
    return
  }

  const kept = useHistoryFilterStore()

  kept.reset()
  kept.tagIds.value = new Set(link.tags)
  kept.search.value = kept.typed.value = link.search ?? ''
}

/**
 * A copy of `set` with `value` added, or removed if it was there.
 */
export function toggled<T>(set: Set<T>, value: T): Set<T> {
  const next = new Set(set)

  if (next.has(value)) {
    next.delete(value)
  } else {
    next.add(value)
  }

  return next
}

/**
 * Create the filter state of one history pane.
 *
 * Args:
 *     options: Getters for the sidebar's host, scope and open view and how
 *         to clear the host filter.
 *
 * Returns:
 *     The search text, type, method, status and tag sets, the rows to show, the
 *     number of active filters, the filters as data and a function that
 *     clears them all.
 */
export function useHistoryFilters(options: HistoryFilterOptions) {
  const history = useHistoryStore()
  const prefs = useFlowTablePrefs()

  const { search, typed, methods, statuses, tagIds, kinds, reset } = useHistoryFilterStore()

  const filters = computed<HistoryFilters>(() => ({
    search:   typed.value,
    methods:  methods.value,
    statuses: statuses.value,
    host:     options.host(),
    scope:    options.scope(),
    tagIds:   tagIds.value,
    kinds:    kinds.value,
  }))

  watchDebounced(search, (value) => (typed.value = value), { debounce: SEARCH_DEBOUNCE_MS })

  watch(
    [filters, options.viewQuery, () => prefs.sorting.value],
    ([current, view]) => {
      void history.apply({ ...toFlowQuery(current), ...sortQuery(prefs.sorting.value) }, (entry) => matchesFilters(entry, current, view))
    },
    { immediate: true },
  )

  const filtered = computed<ProxyEntry[]>(() =>
    statusFilterIsLocal(statuses.value) ? history.rows.filter((row) => statusMatches(row, statuses.value)) : history.rows,
  )

  const activeFilters = computed<number>(
    () => methods.value.size + statuses.value.size + tagIds.value.size + (kinds.value.size === 1 ? 1 : 0) + (options.host() ? 1 : 0) + (search.value ? 1 : 0),
  )

  function clearFilters(): void {
    reset()
    options.clearHost()
  }

  return { search, methods, statuses, tagIds, kinds, filters, filtered, activeFilters, clearFilters }
}
