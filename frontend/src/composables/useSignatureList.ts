/**
 * The signature catalogue as the sidebar shows it: a search over name, id
 * and tags, a filter (all, active, custom) and the matching signatures
 * grouped by category, custom first. A long group shows its first rows
 * until it is opened.
 */

import { computed, ref } from 'vue'
import { useTemplatesStore } from '@/stores/templates'
import { IMPORTED } from '@/api/adapters'
import type { SignatureTemplate } from '@/types'

export type SignatureFilter = 'all' | 'active' | 'custom' | 'imported'

export interface SignatureGroup {
  category: string
  items:    SignatureTemplate[]
  shown:    SignatureTemplate[]
}

/**
 * Rows a group shows before it is opened.
 */
export const GROUP_ROWS = 100

/**
 * Whether a signature matches a lower-cased search query.
 */
export function matchesSignature(template: SignatureTemplate, query: string): boolean {
  if (!query) {
    return true
  }

  return (
    template.name.toLowerCase().includes(query) ||
    template.signature_id.toLowerCase().includes(query) ||
    template.tags.some((tag) => tag.toLowerCase().includes(query))
  )
}

function isCustom(template: SignatureTemplate): boolean {
  return template.source === 'user' && template.category !== IMPORTED
}

export function useSignatureList() {
  const templates = useTemplatesStore()

  const query = ref<string>('')
  const filter = ref<SignatureFilter>('all')
  const opened = ref<Set<string>>(new Set())

  const counts = computed<Record<SignatureFilter, number>>(() => ({
    all:      templates.items.length,
    active:   templates.items.filter((item) => item.is_active).length,
    custom:   templates.items.filter(isCustom).length,
    imported: templates.items.filter((item) => item.category === IMPORTED).length,
  }))

  const groups = computed<SignatureGroup[]>(() => {
    const needle = query.value.trim().toLowerCase()
    const byCategory = new Map<string, SignatureTemplate[]>()

    for (const item of templates.items) {
      if (filter.value === 'active' && !item.is_active) {
        continue
      }

      if (filter.value === 'custom' && !isCustom(item)) {
        continue
      }

      if (filter.value === 'imported' && item.category !== IMPORTED) {
        continue
      }

      if (!matchesSignature(item, needle)) {
        continue
      }

      const category = item.category || 'other'

      byCategory.set(category, [...(byCategory.get(category) ?? []), item])
    }

    return [...byCategory.entries()]
      .sort(([a], [b]) => (a === 'custom' ? -1 : b === 'custom' ? 1 : a.localeCompare(b)))
      .map(([category, found]) => {
        const items = found.sort((a, b) => a.name.localeCompare(b.name))

        return { category, items, shown: opened.value.has(category) ? items : items.slice(0, GROUP_ROWS) }
      })
  })

  const shown = computed<number>(() => groups.value.reduce((sum, group) => sum + group.items.length, 0))

  function openGroup(category: string): void {
    opened.value = new Set([...opened.value, category])
  }

  return { openGroup, query, filter, counts, groups, shown }
}
