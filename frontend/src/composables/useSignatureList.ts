/**
 * The signature library as its list shows it: the loaded rows with a
 * heading where a group starts, the search and filter (both answered by
 * the backend), and which rows are selected. "All" selects everything
 * the search and filter find, loaded or not, and is sent as that search
 * rather than as thousands of ids. A new search or filter clears it.
 */

import { watchDebounced } from '@vueuse/core'
import { computed, ref, watch } from 'vue'
import type { SignatureGroup, SignatureTarget } from '@/api/types'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import type { SignatureTemplate } from '@/types'
import { selectRows, type SelectMode } from '@/utils/rowSelection'

export type SignatureEntry =
  | { key: string; group: SignatureGroup; template?: undefined }
  | { key: string; template: SignatureTemplate; group?: undefined }

/**
 * The rows with a heading before the first of each group.
 */
export function withHeadings(items: SignatureTemplate[], groups: SignatureGroup[]): SignatureEntry[] {
  const known = new Map(groups.map((group) => [group.name, group]))
  const entries: SignatureEntry[] = []
  let current: string | null = null

  for (const template of items) {
    if (template.category !== current) {
      current = template.category
      entries.push({ key: `group-${current}`, group: known.get(current) ?? { name: current, total: 0, active: 0, builtin: 0 } })
    }

    entries.push({ key: `row-${template.pk}`, template })
  }

  return entries
}

export function useSignatureList() {
  const templates = useTemplatesStore()
  const ui = useUiStore()

  const selected = ref<Set<number>>(new Set())
  const all = ref<boolean>(false)
  const anchor = ref<number | null>(null)

  const entries = computed<SignatureEntry[]>(() => withHeadings(templates.items, templates.groups))
  const count = computed<number>(() => (all.value ? templates.total : selected.value.size))
  const target = computed<SignatureTarget>(() => (all.value ? { match: templates.match } : { ids: [...selected.value] }))

  /**
   * Built-in signatures cannot be deleted, so all selected must be the
   * user's.
   */
  const deletable = computed<boolean>(() => {
    if (all.value) {
      return templates.groups.every((group) => !group.builtin)
    }

    return templates.items.every((item) => item.source === 'user' || !selected.value.has(item.pk))
  })

  function clear(): void {
    selected.value = new Set()
    all.value = false
    anchor.value = null
  }

  function selectAll(): void {
    clear()
    all.value = templates.total > 0
  }

  function pick(pk: number, mode: SelectMode): void {
    selected.value = selectRows(all.value ? new Set() : selected.value, templates.items.map((item) => item.pk), pk, anchor.value, mode)
    all.value = false

    if (mode !== 'range') {
      anchor.value = pk
    }
  }

  function isSelected(pk: number): boolean {
    return all.value || selected.value.has(pk)
  }

  watch(() => [templates.query, templates.kind], clear)
  watchDebounced(() => [templates.query, templates.kind], () => void templates.load().catch(ui.fail), { debounce: 180 })

  return { entries, count, target, deletable, clear, selectAll, pick, isSelected }
}
