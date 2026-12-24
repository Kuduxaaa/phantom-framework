/**
 * Saved comparisons of the active workspace, kept by the backend
 * (`docs/guides/comparer.md`): listed pinned first, then most recently changed.
 *
 * The Comparer store applies realtime events here; this store only holds
 * the list and its changes (save, rename, pin, note, delete).
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { comparerApi } from '@/api/resources'
import type { Comparison, ComparisonCreate, ComparisonUpdate } from '@/api/comparerTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { bySavedOrder } from '@/utils/comparerOptions'

export const useComparisonsStore = defineStore('comparisons', () => {
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const items = ref<Comparison[]>([])

  async function load(): Promise<void> {
    items.value = []

    if (!workspace.ready) {
      return
    }

    try {
      items.value = await comparerApi.list()
    } catch (error) {
      ui.fail(error)
    }
  }

  function upsert(comparison: Comparison): void {
    if (!comparison.saved) {
      return
    }

    items.value = [...items.value.filter((item) => item.id !== comparison.id), comparison].sort(bySavedOrder)
  }

  function forget(id: number): void {
    items.value = items.value.filter((item) => item.id !== id)
  }

  async function create(input: ComparisonCreate): Promise<Comparison> {
    const created = await comparerApi.create(input)

    upsert(created)

    return created
  }

  async function update(id: number, input: ComparisonUpdate): Promise<Comparison> {
    const changed = await comparerApi.update(id, input)

    upsert(changed)

    return changed
  }

  async function remove(id: number): Promise<void> {
    await comparerApi.remove(id)
    forget(id)
  }

  watch(() => workspace.ready, () => void load(), { immediate: true })

  return { items, load, upsert, forget, create, update, remove }
})
