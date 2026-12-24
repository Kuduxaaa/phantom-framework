/**
 * Targets of the active vault.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { lower, toTarget } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { targetsApi } from '@/api/resources'
import type { Target as TargetDto, TargetStatus as ApiTargetStatus, TargetType as ApiTargetType } from '@/api/types'
import type { Target, TargetStatus, TargetType } from '@/types'
import { useVaultsStore } from './vaults'

export interface TargetPatch {
  status?: TargetStatus
  target_type?: TargetType
  description?: string | null
}

export const useTargetsStore = defineStore('targets', () => {
  const vaults = useVaultsStore()

  const items = ref<Target[]>([])
  const activeId = ref<number | null>(null)
  const loading = ref(false)
  const ready = ref(false)

  const active = computed<Target | undefined>(() => items.value.find((target) => target.id === activeId.value))

  /**
   * The target added last, the one work is most likely about.
   */
  const newest = computed<Target | undefined>(() => items.value.filter((target) => !target.is_wildcard).reduce<Target | undefined>((best, target) => (best && best.id > target.id ? best : target), undefined))

  let loadedVault: number | null = null

  /**
   * Load the active vault's list. Switching vaults clears it at once;
   * reloading the same vault (after a reconnect) keeps what is shown, and
   * the current selection, until fresh data arrives.
   */
  async function load(): Promise<void> {
    const vaultId = vaults.activeId

    if (vaultId !== loadedVault) {
      ready.value = false
      items.value = []
      activeId.value = null
      loadedVault = vaultId
    }

    if (vaultId === null) {
      return
    }

    loading.value = true

    try {
      const list = (await targetsApi.list(vaultId)).map(toTarget)

      if (vaultId === vaults.activeId) {
        items.value = list
      }
    } finally {
      loading.value = false
      ready.value = vaultId === loadedVault
    }
  }

  function setActive(id: number | null): void {
    activeId.value = id
  }

  function byId(id: number): Target | undefined {
    return items.value.find((target) => target.id === id)
  }

  /**
   * The target with this identifier, whatever its letter case.
   */
  function named(identifier: string): Target | undefined {
    return items.value.find((target) => target.identifier.toLowerCase() === identifier.toLowerCase())
  }

  async function create(input: { identifier: string; target_type: TargetType; description?: string | null }): Promise<Target> {
    const vaultId = requireVault()

    const target = toTarget(
      await targetsApi.create(vaultId, {
        identifier:  input.identifier,
        target_type: lower<ApiTargetType>(input.target_type),
        description: input.description ?? null,
      }),
    )

    if (vaultId === vaults.activeId) {
      upsert(target)
    }

    return target
  }

  async function update(id: number, patch: TargetPatch): Promise<Target> {
    const vaultId = requireVault()

    const target = toTarget(
      await targetsApi.update(vaultId, id, {
        status:      patch.status ? lower<ApiTargetStatus>(patch.status) : undefined,
        target_type: patch.target_type ? lower<ApiTargetType>(patch.target_type) : undefined,
        description: patch.description,
      }),
    )

    if (vaultId === vaults.activeId) {
      upsert(target)
    }

    return target
  }

  async function remove(id: number): Promise<void> {
    const vaultId = requireVault()

    await targetsApi.remove(vaultId, id)

    if (vaultId === vaults.activeId) {
      drop(id)
    }
  }

  function requireVault(): number {
    if (vaults.activeId === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaults.activeId
  }

  function upsert(target: Target): void {
    const index = items.value.findIndex((item) => item.id === target.id)

    if (index === -1) {
      items.value.push(target)
      items.value.sort((a, b) => a.identifier.localeCompare(b.identifier))
    } else {
      items.value[index] = target
    }
  }

  function drop(id: number): void {
    items.value = items.value.filter((target) => target.id !== id)

    if (activeId.value === id) {
      activeId.value = null
    }
  }

  function belongs(vaultId: number | null): boolean {
    return vaultId !== null && vaultId === vaults.activeId
  }

  realtime.on('target.created', (m) => belongs(m.vault_id) && upsert(toTarget(m.data as TargetDto)))
  realtime.on('target.updated', (m) => belongs(m.vault_id) && upsert(toTarget(m.data as TargetDto)))
  realtime.on('target.deleted', (m) => belongs(m.vault_id) && drop((m.data as { id: number }).id))
  realtime.on('reconnected', () => void load())

  watch(() => vaults.activeId, load, { immediate: true })

  return { items, activeId, active, newest, loading, ready, load, setActive, byId, named, create, update, remove }
})
