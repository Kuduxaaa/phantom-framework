<script setup lang="ts">
/**
 * Sticky header row of the HTTP history table.
 *
 * Click a column to sort it, drag its right edge to resize (double-click
 * restores the default width), and drag the header onto another one to
 * move the column there; from the keyboard, Alt+Left and Alt+Right on a
 * focused header move its column one place. Only the columns in `shown`
 * are drawn, the ones the table fitted into its width.
 */

import { ref } from 'vue'
import type { Table } from '@tanstack/vue-table'
import PIcon from '@/components/atoms/PIcon.vue'
import type { FlowColumn } from '@/composables/useFlowTablePrefs'
import type { ProxyEntry } from '@/types'
import { COLUMN_META } from '@/utils/flowColumns'

interface Props {
  table:        Table<ProxyEntry>
  shown:        string[]
  gridTemplate: string
  minWidth:     number
}

const props = defineProps<Props>()

const draggingColumn = ref<string | null>(null)

function currentOrder(): string[] {
  const state = props.table.getState().columnOrder

  return state.length ? [...state] : props.table.getAllLeafColumns().map((column) => column.id)
}

/**
 * Move a column one place among the drawn columns (Alt+Left/Right).
 */
function nudge(id: string, delta: -1 | 1): void {
  const order = currentOrder()
  const visible = order.filter((column) => props.shown.includes(column))
  const neighbour = visible[visible.indexOf(id) + delta]

  if (!neighbour) {
    return
  }

  order.splice(order.indexOf(id), 1)
  order.splice(order.indexOf(neighbour) + (delta > 0 ? 1 : 0), 0, id)
  props.table.setColumnOrder(order)
}

/**
 * Move the dragged column in front of the one it was dropped on.
 */
function onHeaderDrop(target: string): void {
  const source = draggingColumn.value

  draggingColumn.value = null

  if (!source || source === target) {
    return
  }

  const order = currentOrder()

  order.splice(order.indexOf(source), 1)
  order.splice(order.indexOf(target), 0, source)
  props.table.setColumnOrder(order)
}
</script>

<template>
  <div class="p-flows__head" role="row" :style="{ gridTemplateColumns: gridTemplate, minWidth: `${minWidth}px` }">
    <div
      v-for="header in table.getFlatHeaders().filter((item) => shown.includes(item.id))"
      :key="header.id"
      class="p-flows__th"
      :class="{
        'is-end': COLUMN_META[header.id as FlowColumn].align === 'end',
        'is-sorted': header.column.getIsSorted(),
        'is-drop': draggingColumn && draggingColumn !== header.id,
      }"
      role="columnheader"
      :aria-sort="header.column.getIsSorted() === 'asc' ? 'ascending' : header.column.getIsSorted() === 'desc' ? 'descending' : 'none'"
      draggable="true"
      @dragstart="draggingColumn = header.id"
      @dragend="draggingColumn = null"
      @dragover.prevent
      @drop="onHeaderDrop(header.id)"
    >
      <button
        type="button"
        class="p-flows__sort"
        :aria-label="`${COLUMN_META[header.id as FlowColumn].label}: sort; Alt+Left or Alt+Right moves the column`"
        @click="header.column.toggleSorting()"
        @keydown.alt.left.prevent="nudge(header.id, -1)"
        @keydown.alt.right.prevent="nudge(header.id, 1)"
      >
        <PIcon v-if="header.id === 'star'" name="star" :size="12" class="p-flows__head-star" />
        <template v-else>{{ COLUMN_META[header.id as FlowColumn].label }}</template>
        <PIcon
          v-if="header.column.getIsSorted()"
          name="chevron-down"
          :size="11"
          class="p-flows__arrow"
          :class="{ 'is-asc': header.column.getIsSorted() === 'asc' }"
        />
      </button>

      <span
        class="p-flows__resize"
        :class="{ 'is-resizing': header.column.getIsResizing() }"
        @mousedown.stop="header.getResizeHandler()($event)"
        @dblclick.stop="header.column.resetSize()"
        @dragstart.prevent
      />
    </div>
  </div>
</template>

<style scoped>
.p-flows__head-star {
  color: var(--fg-faint);
}

.p-flows__head {
  position: sticky;
  top: 0;
  z-index: 2;
  display: grid;
  height: 34px;
  padding: 0 8px;
  background: var(--surface);
  box-shadow: inset 0 -1px 0 var(--line);
}

.p-flows__th {
  position: relative;
  display: flex;
  align-items: center;
  min-width: 0;
  padding: 0 8px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
  cursor: grab;
  user-select: none;
}

.p-flows__th.is-end {
  justify-content: flex-end;
}

.p-flows__th.is-sorted {
  color: var(--fg-muted);
}

.p-flows__th.is-drop:hover {
  box-shadow: inset 2px 0 0 var(--fg-subtle);
}

.p-flows__sort {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  letter-spacing: inherit;
  text-transform: inherit;
}

.p-flows__sort:hover {
  color: var(--fg-muted);
}

.p-flows__arrow {
  transition: transform var(--dur) var(--ease-out);
}

.p-flows__arrow.is-asc {
  transform: rotate(180deg);
}

.p-flows__resize {
  position: absolute;
  top: 8px;
  right: 0;
  bottom: 8px;
  width: 7px;
  cursor: col-resize;
  touch-action: none;
}

.p-flows__resize::after {
  content: '';
  position: absolute;
  top: 0;
  bottom: 0;
  left: 3px;
  width: 1px;
  background: var(--line);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-flows__resize:hover::after,
.p-flows__resize.is-resizing::after {
  background: var(--accent);
}
</style>
