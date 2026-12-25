<script setup lang="ts">
/**
 * HTTP history: one compact toolbar (search, method, status and tag
 * filters, saved views, column layout), the virtualized table and the
 * resizable request panel.
 *
 * The scope view (all, in scope, bookmarked or a saved view) and the host
 * filter come from the proxy sidebar; the other filters are local to this
 * pane. The backend evaluates every filter, and scrolling near the end
 * loads older matching pages. Several rows can be selected for batch
 * bookmarking, tagging and deleting (always confirmed in place). The
 * open request, the selection, the first rows and the filters are
 * published to the workspace context, so an agent knows what is shown.
 *
 * The request detail opens below the table by default (full-width rows,
 * request and response side by side) or beside it; the toolbar switch,
 * Alt+L and the palette change it, and the agent panel in a narrow
 * window shows it below whatever was chosen (`useDetailLayout`). Below,
 * a divider shares the height between table and detail.
 */

import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PSplitDivider from '@/components/atoms/PSplitDivider.vue'
import PFlowDeleteConfirm from './PFlowDeleteConfirm.vue'
import PFlowTable from './PFlowTable.vue'
import PHistoryBulkBar from './PHistoryBulkBar.vue'
import PHistoryDetailAside from './PHistoryDetailAside.vue'
import PHistoryDetailBottom from './PHistoryDetailBottom.vue'
import PHistoryEmpty from './PHistoryEmpty.vue'
import PHistoryToolbar from './PHistoryToolbar.vue'
import type { HistoryViewQuery } from '@/api/annotationTypes'
import { useDetailGrid } from '@/composables/useDetailLayout'
import { useHistoryFilters } from '@/composables/useHistoryFilters'
import { useLiveHold } from '@/composables/useLiveHold'
import { searchProblem } from '@/utils/historySearch'
import { useHistoryRowActions } from '@/composables/useHistoryRowActions'
import { useContextPart } from '@/composables/useWorkspaceContext'
import { isTyping, useHistorySelection } from '@/composables/useHistorySelection'
import { useFlowDeleteStore } from '@/stores/flowDelete'
import { useHistoryStore } from '@/stores/history'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import type { ProxyEntry } from '@/types'
import { flowItem, historyFilters } from '@/utils/agent/contextParts'
import { isLayoutShortcut, TABLE_SPLIT } from '@/utils/detailLayout'
import type { HistoryScope } from '@/utils/historyQuery'
import './history-pane.css'

interface Props {
  host?:      string | null
  scope?:     HistoryScope
  viewQuery?: HistoryViewQuery | null
}

const props = withDefaults(defineProps<Props>(), {
  host:      null,
  scope:     'all',
  viewQuery: null,
})

const emit = defineEmits<{
  'update:host':  [value: string | null]
  'update:scope': [value: HistoryScope]
  repeat:         [send: boolean]
  compared:       [full: boolean]
}>()

const proxy = useProxyStore()
const history = useHistoryStore()
const flowDelete = useFlowDeleteStore()
const ui = useUiStore()

const toolbar = ref<InstanceType<typeof PHistoryToolbar> | null>(null)
const pane = ref<HTMLElement | null>(null)
const noteFocus = ref<number>(0)

const route = useRoute()

const { search, methods, statuses, tagIds, kinds, filters, filtered, activeFilters, clearFilters } = useHistoryFilters({
  host:        () => props.host,
  scope:       () => props.scope,
  viewQuery:   () => props.viewQuery,
  clearHost:   () => emit('update:host', null),
})

watch(() => route.query.search, (value) => {
  if (typeof value === 'string') {
    search.value = value
  }
})

const { paused, display, held, resume, toggle: toggleHold } = useLiveHold(filtered)

watch([search, () => props.host, () => props.scope, methods, statuses, tagIds, kinds], () => {
  if (paused.value) {
    resume()
  }
})

const selection = useHistorySelection(display)

const ignored = computed<string | null>(() => searchProblem(search.value))

const { repeat, compare } = useHistoryRowActions({
  repeat:   (send) => emit('repeat', send),
  compared: (full) => emit('compared', full),
})

const openRow = computed<ProxyEntry | undefined>(() => history.rows.find((row) => row.id === proxy.selectedId) ?? proxy.selected)

const detailRow = computed<ProxyEntry | undefined>(() => (selection.multi.value ? undefined : openRow.value))

const { state: layout, effective, below, rows } = useDetailGrid('history', pane, () => Boolean(detailRow.value), true)

const total = computed<number>(() => proxy.hosts.reduce((sum, host) => sum + host.count, 0))

const narrowed = computed<boolean>(() => history.filtered || statuses.value.size > 0)

useContextPart('proxy.history', () => ({
  open:      openRow.value && !selection.multi.value ? [{ kind: 'flow', id: openRow.value.id }] : [],
  selection: { refs: selection.multi.value ? [...selection.ids.value].map((id) => ({ kind: 'flow' as const, id })) : [] },
  visible:   { items: filtered.value.slice(0, 50).map(flowItem), total: narrowed.value ? filtered.value.length : total.value },
  filters:   historyFilters(filters.value),
}))

function writeNote(row: ProxyEntry): void {
  proxy.select(row.id).catch(ui.fail)
  noteFocus.value += 1
}

function openTags(): void {
  if (selection.multi.value) {
    selection.bulkTags.value = true
  } else {
    selection.panelTags.value = true
  }
}

function showAll(): void {
  clearFilters()
  emit('update:scope', 'all')
}

function loadOlder(): void {
  if (!history.loading && !history.exhausted) {
    history.loadOlder().catch(ui.fail)
  }
}

/**
 * "/" focuses the search field, Alt+L switches the detail layout; B, T
 * and Esc act on the selection.
 */
function onKeydown(event: KeyboardEvent): void {
  if (isLayoutShortcut(event)) {
    event.preventDefault()
    layout.toggle()

    return
  }

  if (event.key === '/' && !isTyping(event.target)) {
    event.preventDefault()
    toolbar.value?.focusSearch()

    return
  }

  selection.onKeydown(event)
}

onMounted(() => window.addEventListener('keydown', onKeydown))
onBeforeUnmount(() => window.removeEventListener('keydown', onKeydown))
</script>

<template>
  <PHistoryEmpty v-if="!proxy.items.length" />

  <div v-else ref="pane" class="p-history">
    <PHistoryToolbar
      ref="toolbar"
      v-model:layout="layout.chosen.value"
      :forced="effective.forced"
      v-model:search="search"
      v-model:methods="methods"
      v-model:statuses="statuses"
      v-model:tag-ids="tagIds"
      v-model:kinds="kinds"
      :host="host"
      :filters="filters"
      :view-query="viewQuery"
      :active-filters="activeFilters"
      :shown="narrowed ? display.length : total"
      :more="narrowed && !history.exhausted"
      :total="total"
      :selected-ids="selection.multi.value ? [...selection.ids.value] : []"
      :paused="paused"
      :held="held"
      @clear-host="emit('update:host', null)"
      @clear="clearFilters"
      @toggle-hold="toggleHold"
      @saved="(id: number) => emit('update:scope', `view:${id}`)"
    />

    <div class="p-history__body" :class="{ 'is-bottom': below }" :style="rows">
      <div v-if="!display.length && history.loading" class="p-history__none">
        <span class="p-history__spinner" />
      </div>

      <div v-else-if="!display.length" class="p-history__none">
        {{ scope === 'bookmarked' ? 'No bookmarked requests yet. Press B on a request to bookmark it.' : ignored ?? 'No requests match these filters.' }}
        <button v-if="activeFilters || scope !== 'all'" type="button" @click="showAll">Show all traffic</button>
      </div>

      <PFlowTable
        v-else
        :rows="display"
        :selected-id="proxy.selectedId"
        :selected-ids="selection.ids.value"
        @select="selection.select"
        @note="writeNote"
        @tags="openTags"
        @repeat="repeat"
        @filter-host="(value: string) => emit('update:host', value)"
        @compare="compare"
        @near-end="loadOlder"
      />

      <template v-if="below && detailRow">
        <PSplitDivider
          v-model="layout.tableRatio.value"
          orientation="horizontal"
          :min="TABLE_SPLIT.min"
          :max="TABLE_SPLIT.max"
          :reset="TABLE_SPLIT.reset"
          :step="0.05"
          label="Resize history table and request detail"
        />

        <PHistoryDetailBottom
          v-model:tags-open="selection.panelTags.value"
          :request="detailRow"
          :note-focus="noteFocus"
          @repeat="(send: boolean) => emit('repeat', send)"
        />
      </template>

      <PHistoryDetailAside
        v-else-if="!below"
        v-model:tags-open="selection.panelTags.value"
        :request="detailRow"
        :note-focus="noteFocus"
        @repeat="(send: boolean) => emit('repeat', send)"
      />

      <Transition name="p-history__bulk" mode="out-in">
        <PFlowDeleteConfirm v-if="flowDelete.pending" />
        <PHistoryBulkBar
          v-else-if="selection.multi.value"
          v-model:tags-open="selection.bulkTags.value"
          :rows="selection.selectedRows.value"
          @clear="selection.clear"
        />
      </Transition>
    </div>
  </div>
</template>
