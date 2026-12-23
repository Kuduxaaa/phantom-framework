/**
 * Saved comparisons of the active vault, kept by the backend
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
import { useVaultsStore } from '@/stores/vaults'
import { bySavedOrder } from '@/utils/comparerOptions'

export const useComparisonsStore = defineStore('comparisons', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const items = ref<Comparison[]>([])
  const vaultId = computed<number | null>(() => vaults.activeId)

  function requireVault(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    items.value = []

    if (vaultId.value === null) {
      return
    }

    try {
      items.value = await comparerApi.list(vaultId.value)
    } catch (error) {
      ui.fail(error)
    }
  }

  function upsert(comparison: Comparison): void {
    if (!comparison.saved || comparison.vault_id !== vaultId.value) {
      return
    }

    items.value = [...items.value.filter((item) => item.id !== comparison.id), comparison].sort(bySavedOrder)
  }

  function forget(id: number): void {
    items.value = items.value.filter((item) => item.id !== id)
  }

  async function create(input: ComparisonCreate): Promise<Comparison> {
    const created = await comparerApi.create(requireVault(), input)

    upsert(created)

    return created
  }

  async function update(id: number, input: ComparisonUpdate): Promise<Comparison> {
    const changed = await comparerApi.update(requireVault(), id, input)

    upsert(changed)

    return changed
  }

  async function remove(id: number): Promise<void> {
    await comparerApi.remove(requireVault(), id)
    forget(id)
  }

  watch(vaultId, () => void load(), { immediate: true })

  return { items, requireVault, load, upsert, forget, create, update, remove }
})
