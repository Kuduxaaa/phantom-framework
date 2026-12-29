<script setup lang="ts">
/**
 * Toolbar of the HTTP history: search, one Filter menu with what is
 * set as chips (the sidebar's host too), Clear, Save view, the request
 * count, and one menu for the table (layout, columns, HAR). Filters run on the backend, so the
 * count reads "200+" while older matches are still to be loaded.
 * `focusSearch()` is exposed for the pane's `/` shortcut.
 * When the toolbar runs short of room the search field narrows and
 * the count drops its noun, so the controls on the right are never cut.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PHistoryColumnsMenu from './PHistoryColumnsMenu.vue'
import PHistoryFilters from './PHistoryFilters.vue'
import PHistorySearch from './PHistorySearch.vue'
import PSaveViewButton from './PSaveViewButton.vue'
import type { HistoryViewQuery } from '@/api/annotationTypes'
import type { StatusClass } from '@/composables/useHistoryFilters'
import type { FlowKind } from '@/api/websocketTypes'
import { isFiltered, toFlowQuery, type HistoryFilters } from '@/utils/historyQuery'
import type { DetailLayout } from '@/utils/detailLayout'
import type { HarExportScope } from '@/utils/har'

interface Props {
  host:          string | null
  filters:       HistoryFilters
  viewQuery:     HistoryViewQuery | null
  activeFilters: number
  shown:         number
  more:          boolean
  total:         number
  selectedIds:   number[]
  forced:        boolean
  paused:        boolean
  held:          number
}

const props = defineProps<Props>()

const emit = defineEmits<{
  clearHost:  []
  clear:      []
  toggleHold: []
  saved:      [id: number]
}>()

const search = defineModel<string>('search', { required: true })
const methods = defineModel<Set<string>>('methods', { required: true })
const statuses = defineModel<Set<StatusClass>>('statuses', { required: true })
const tagIds = defineModel<Set<number>>('tagIds', { required: true })
const kinds = defineModel<Set<FlowKind>>('kinds', { required: true })

const layout = defineModel<DetailLayout>('layout', { required: true })

const harScope = computed<HarExportScope>(() => ({ query: toFlowQuery(props.filters), ids: props.selectedIds }))
const harFiltered = computed<boolean>(() => isFiltered(harScope.value.query))

const searchField = ref<InstanceType<typeof PHistorySearch> | null>(null)

function focusSearch(): void {
  searchField.value?.focus()
}

defineExpose({ focusSearch })
</script>

<template>
  <div class="p-history__toolbar">
    <PHistorySearch ref="searchField" v-model="search" />

    <PHistoryFilters
      v-model:search="search"
      v-model:methods="methods"
      v-model:statuses="statuses"
      v-model:tag-ids="tagIds"
      v-model:kinds="kinds"
    />

    <button v-if="host" type="button" class="p-history__chip" @click="emit('clearHost')">
      {{ host }}
      <PIcon name="close" :size="11" />
    </button>

    <button v-if="activeFilters" type="button" class="p-history__clear" @click="emit('clear')">Clear</button>

    <span class="p-history__spacer" />

    <button
      type="button"
      class="p-history__hold"
      :class="{ 'is-paused': paused }"
      :aria-pressed="paused"
      :title="paused ? 'Resume live capture' : 'Hold the list so new rows do not shift it while you work'"
      @click="emit('toggleHold')"
    >
      <PIcon :name="paused ? 'play' : 'pause'" :size="12" />
      <span v-if="paused && held">{{ held.toLocaleString() }} new</span>
      <span v-else>{{ paused ? 'Resume' : 'Pause' }}</span>
    </button>

    <PSaveViewButton v-if="activeFilters || filters.scope !== 'all'" :filters="filters" :view-query="viewQuery" @saved="(id: number) => emit('saved', id)" />

    <span class="p-history__count">
      <b>{{ shown.toLocaleString() }}{{ more ? '+' : '' }}</b>
      <template v-if="shown !== total || more"> of {{ total.toLocaleString() }}</template>
      <span class="p-history__noun">{{ shown === 1 && !more ? 'request' : 'requests' }}</span>
    </span>

    <PHistoryColumnsMenu v-model:layout="layout" :scope="harScope" :filtered="harFiltered" :forced="forced" />
  </div>
</template>

<style scoped>
.p-history__toolbar {
  display: flex;
  container-type: inline-size;
  align-items: center;
  gap: 6px;
  height: 44px;
  flex-shrink: 0;
  padding: 0 12px 6px 16px;
}

.p-history__toolbar :deep(.p-history__chip) {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  height: 26px;
  padding: 0 8px 0 10px;
  border-radius: var(--r-full);
  background: var(--active);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-history__clear {
  height: 28px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-history__clear:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-history__spacer {
  flex: 1;
}

.p-history__hold {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-history__hold:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-history__hold.is-paused {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 12%, transparent);
}

.p-history__count {
  font-size: var(--t-base);
  color: var(--fg-faint);
  white-space: nowrap;
  margin-right: 8px;
}

.p-history__noun {
  margin-left: 0.3em;
}

.p-history__count b {
  font-weight: 500;
  color: var(--fg-muted);
  font-variant-numeric: tabular-nums;
}

@container (max-width: 900px) {
  .p-history__noun {
    display: none;
  }
}

@media (max-width: 1366px) {
  .p-history__toolbar {
    height: 46px;
    padding: 0 10px 0 12px;
  }
}

@media (max-width: 899.98px) {
  .p-history__toolbar {
    flex-wrap: wrap;
    height: auto;
    min-height: 52px;
    padding: 8px 12px;
  }

  .p-history__toolbar > * {
    flex-shrink: 0;
  }
}
</style>
