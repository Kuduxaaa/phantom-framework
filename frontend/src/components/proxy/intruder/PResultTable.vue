<script setup lang="ts">
/**
 * Attack results as a windowed table (only rows in view render): index, payloads, status, length,
 * time, matched matchers and errors. Clicking a sortable header sorts on
 * the backend; scrolling near the end loads the next page; each row has
 * the result menu.
 */

import { computed, ref, watch } from 'vue'
import PResultRowMenu from './PResultRowMenu.vue'
import { useRowWindow } from '@/composables/useRowWindow'
import type { AttackResult, ResultSort } from '@/api/intruderTypes'
import type { AttackResultsState } from '@/composables/useAttackResults'
import type { ResultActions } from '@/composables/useResultActions'
import { EMPTY_FILTERS, isFiltered } from '@/utils/intruderQuery'
import { diffLabel, payloadSummary } from '@/utils/intruderResults'

interface Props {
  state:   AttackResultsState
  actions: ResultActions
}

const props = defineProps<Props>()

const ROW_HEIGHT = 32

const COLUMNS: { key: ResultSort | null; label: string }[] = [
  { key: 'index',  label: '#' },
  { key: null,     label: 'Payloads' },
  { key: 'status', label: 'Status' },
  { key: 'length', label: 'Length' },
  { key: 'time',   label: 'Time' },
  { key: null,     label: 'Matched' },
]

const scroller = ref<HTMLElement | null>(null)
const menuRow = ref<AttackResult | null>(null)

const original = computed<AttackResult | null>(() => props.state.original.value)

const { items, total } = useRowWindow(scroller, () => props.state.rows.value.length, ROW_HEIGHT)

watch(items, (visible) => {
  const last = visible[visible.length - 1]

  if (last && last.index >= props.state.rows.value.length - 20) {
    void props.state.more()
  }
})

function arrow(key: ResultSort | null): string {
  return key && props.state.sort.value === key ? (props.state.order.value === 'asc' ? '↑' : '↓') : ''
}
</script>

<template>
  <div class="p-results" role="grid" aria-label="Attack results" :aria-rowcount="state.rows.value.length">
    <div class="p-results__head" role="row">
      <span
        v-for="column in COLUMNS"
        :key="column.label"
        class="p-results__th"
        role="columnheader"
        :aria-sort="column.key && state.sort.value === column.key ? (state.order.value === 'asc' ? 'ascending' : 'descending') : undefined"
      >
        <button type="button" :disabled="!column.key" @click="column.key && state.sortBy(column.key)">
          {{ column.label }} <span aria-hidden="true">{{ arrow(column.key) }}</span>
        </button>
      </span>
    </div>

    <div
      v-if="original"
      class="p-results__row p-results__original"
      :class="{ 'is-active': state.selected.value === original.index }"
      role="row"
      :aria-selected="state.selected.value === original.index"
      @click="state.select(original.index)"
    >
      <span role="gridcell" class="is-num">Orig</span>
      <span role="gridcell" class="is-payload">{{ payloadSummary(original) }}</span>
      <span role="gridcell" class="is-num" :class="`is-s${String(original.status_code ?? 0).charAt(0)}`">{{ original.status_code || '—' }}</span>
      <span role="gridcell" class="is-num">{{ original.length.toLocaleString() }}</span>
      <span role="gridcell" class="is-num">{{ original.duration_ms ?? '—' }}</span>
      <span role="gridcell" class="is-matched"><i v-for="id in original.matched" :key="id">{{ id }}</i></span>
    </div>

    <PResultRowMenu :row="menuRow" :actions="actions">
      <div class="p-results__area">
        <div ref="scroller" class="p-results__scroll">
          <div :style="{ height: `${total}px`, position: 'relative' }">
            <div
              v-for="item in items"
              :key="state.rows.value[item.index]?.index ?? item.index"
              class="p-results__row"
              :class="{
                'is-active': state.selected.value === state.rows.value[item.index]?.index,
                'is-hit':    state.rows.value[item.index]?.matched.length,
                'is-error':  state.rows.value[item.index]?.error,
              }"
              :style="{ transform: `translateY(${item.start}px)`, height: `${ROW_HEIGHT}px` }"
              role="row"
              :aria-rowindex="item.index + 1"
              :aria-selected="state.selected.value === state.rows.value[item.index]?.index"
              @click="state.select(state.rows.value[item.index]!.index)"
              @contextmenu="menuRow = state.rows.value[item.index] ?? null"
            >
              <template v-if="state.rows.value[item.index]">
                <span role="gridcell" class="is-num">{{ state.rows.value[item.index]!.index }}</span>
                <span role="gridcell" class="is-payload">{{ payloadSummary(state.rows.value[item.index]!) }}</span>
                <span role="gridcell" class="is-num" :class="original && state.rows.value[item.index]!.status_code === original.status_code ? 'is-same' : `is-s${String(state.rows.value[item.index]!.status_code ?? 0).charAt(0)}`">{{ state.rows.value[item.index]!.status_code || '—' }}</span>
                <span role="gridcell" class="is-num">{{ state.rows.value[item.index]!.length.toLocaleString() }}<i v-if="original" class="is-delta">{{ diffLabel(state.rows.value[item.index]!.length, original.length) }}</i></span>
                <span role="gridcell" class="is-num">{{ state.rows.value[item.index]!.duration_ms ?? '—' }}<i v-if="original" class="is-delta">{{ diffLabel(state.rows.value[item.index]!.duration_ms, original.duration_ms) }}</i></span>
                <span role="gridcell" class="is-matched">
                  <i v-for="id in state.rows.value[item.index]!.matched" :key="id">{{ id }}</i>
                  <em v-if="state.rows.value[item.index]!.error" :title="state.rows.value[item.index]!.error!">{{ state.rows.value[item.index]!.error }}</em>
                </span>
              </template>
            </div>
          </div>

          <p v-if="!state.rows.value.length && !state.loading.value" class="p-results__empty">
            <template v-if="isFiltered(state.filters.value)">No results match these filters. <button type="button" @click="state.filters.value = { ...EMPTY_FILTERS }">Clear filters</button></template>
            <template v-else>No results yet.</template>
          </p>
        </div>
      </div>
    </PResultRowMenu>
  </div>
</template>

<style scoped src="./result-table.css"></style>
