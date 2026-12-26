/**
 * TanStack table instance of the HTTP history, bound to the remembered
 * layout preferences, plus the grid template its rows share. The columns
 * drawn are fitted to the room the table has (`utils/flowFit`), so the
 * remembered layout is never changed by a narrow window.
 */

import { computed } from 'vue'
import {
  getCoreRowModel,
  getSortedRowModel,
  useVueTable,
  type ColumnDef,
  type Updater,
} from '@tanstack/vue-table'
import { useFlowTablePrefs, type FlowColumn } from '@/composables/useFlowTablePrefs'
import type { ProxyEntry } from '@/types'
import { COLUMN_META, FLOW_ACCESSORS, hostLabel } from '@/utils/flowColumns'
import { fitFlowColumns } from '@/utils/flowFit'

const columns: ColumnDef<ProxyEntry>[] = (Object.keys(COLUMN_META) as FlowColumn[]).map((id) => ({
  id,
  accessorFn: FLOW_ACCESSORS[id],
  header:     COLUMN_META[id].label,
  size:       COLUMN_META[id].size,
  minSize:    COLUMN_META[id].min,
  maxSize:    id === 'star' ? COLUMN_META[id].size : 900,
  enableResizing: id !== 'star',
}))

function apply<T>(updater: Updater<T>, current: T): T {
  return typeof updater === 'function' ? (updater as (old: T) => T)(current) : updater
}

/**
 * Create the table for the given rows.
 *
 * Args:
 *     data: Getter of the rows to show, already filtered.
 *     available: Getter of the width the rows have in pixels (0 while
 *         not measured).
 *
 * Returns:
 *     The table, its sorted rows, the columns drawn, the shared CSS grid
 *     template, the minimum width in pixels and the layout preferences.
 */
export function useFlowTable(data: () => ProxyEntry[], available: () => number) {
  const prefs = useFlowTablePrefs()

  const table = useVueTable({
    get data() {
      return data()
    },
    columns,
    columnResizeMode:  'onChange',
    enableSortingRemoval: false,
    getRowId:          (row) => String(row.id),
    getCoreRowModel:   getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    state: {
      get sorting() {
        return prefs.sorting.value
      },
      get columnOrder() {
        return prefs.order.value
      },
      get columnSizing() {
        return prefs.sizing.value
      },
      get columnVisibility() {
        return prefs.visibility.value
      },
    },
    onSortingChange:          (updater) => (prefs.sorting.value = apply(updater, prefs.sorting.value)),
    onColumnOrderChange:      (updater) => (prefs.order.value = apply(updater, prefs.order.value)),
    onColumnSizingChange:     (updater) => (prefs.sizing.value = apply(updater, prefs.sizing.value)),
    onColumnVisibilityChange: (updater) => (prefs.visibility.value = apply(updater, prefs.visibility.value)),
  })

  const rows = computed(() => table.getRowModel().rows)

  const wanted = computed(() => table.getVisibleLeafColumns())

  const hasTags = computed<boolean>(() => data().some((row) => row.tag_ids.length > 0))

  /**
   * The room the longest host listed needs, with its lock and the padding
   * of the cell; nothing once the user has set the width.
   */
  const host = computed<number | undefined>(() => (prefs.sizing.value.host === undefined
    ? Math.ceil(data().reduce((longest, row) => Math.max(longest, hostLabel(row).length), 0) * 7.4) + 34
    : undefined))

  const fit = computed(() => fitFlowColumns(
    wanted.value.map((column) => ({ id: column.id as FlowColumn, size: column.getSize() })),
    { available: available(), hasTags: hasTags.value, host: host.value },
  ))

  const visibleColumns = computed(() => wanted.value.filter((column) => !fit.value.hidden.has(column.id as FlowColumn)))

  const sizeOf = (id: string): number => fit.value.sizes[id as FlowColumn] ?? 0

  const gridTemplate = computed<string>(() =>
    visibleColumns.value
      .map((column) => (column.id === 'path' ? `minmax(${sizeOf(column.id)}px, 1fr)` : `${sizeOf(column.id)}px`))
      .join(' '),
  )

  const minWidth = computed<number>(() => visibleColumns.value.reduce((sum, column) => sum + sizeOf(column.id), 0) + 16)

  return { table, rows, visibleColumns, gridTemplate, minWidth, prefs }
}
