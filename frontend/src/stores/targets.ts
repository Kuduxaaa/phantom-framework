/**
 * Targets of the active workspace.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { lower, toTarget } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { targetsApi } from '@/api/resources'
import type { Target as TargetDto, TargetStatus as ApiTargetStatus, TargetType as ApiTargetType } from '@/api/types'
import type { Target, TargetStatus, TargetType } from '@/types'
import { useWorkspaceStore } from './workspace'

export interface TargetPatch {
  status?: TargetStatus
  target_type?: TargetType
  description?: string | null
}

export const useTargetsStore = defineStore('targets', () => {
  const workspace = useWorkspaceStore()

  const items = ref<Target[]>([])
  const activeId = ref<number | null>(null)
  const loading = ref(false)
  const ready = ref(false)

  const active = computed<Target | undefined>(() => items.value.find((target) => target.id === activeId.value))

  /**
   * The target added last, the one work is most likely about.
   */
  const newest = computed<Target | undefined>(() => items.value.filter((target) => !target.is_wildcard).reduce<Target | undefined>((best, target) => (best && best.id > target.id ? best : target), undefined))

  /**
   * Load the list. Reloading (after a reconnect) keeps what is shown, and
   * the current selection, until fresh data arrives.
   */
  async function load(): Promise<void> {
    if (!workspace.ready) {
      return
    }

    loading.value = true

    try {
      const list = (await targetsApi.list()).map(toTarget)

      items.value = list
    } finally {
      loading.value = false
      ready.value = true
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
    const target = toTarget(
      await targetsApi.create({
        identifier:  input.identifier,
        target_type: lower<ApiTargetType>(input.target_type),
        description: input.description ?? null,
      }),
    )

    upsert(target)

    return target
  }

  async function update(id: number, patch: TargetPatch): Promise<Target> {
    const target = toTarget(
      await targetsApi.update(id, {
        status:      patch.status ? lower<ApiTargetStatus>(patch.status) : undefined,
        target_type: patch.target_type ? lower<ApiTargetType>(patch.target_type) : undefined,
        description: patch.description,
      }),
    )

    upsert(target)

    return target
  }

  async function remove(id: number): Promise<void> {
    await targetsApi.remove(id)

    drop(id)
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

  function belongs(): boolean {
    return workspace.ready
  }

  realtime.on('target.created', (m) => belongs() && upsert(toTarget(m.data as TargetDto)))
  realtime.on('target.updated', (m) => belongs() && upsert(toTarget(m.data as TargetDto)))
  realtime.on('target.deleted', (m) => belongs() && drop((m.data as { id: number }).id))
  realtime.on('reconnected', () => void load())

  watch(() => workspace.ready, load, { immediate: true })

  return { items, activeId, active, newest, loading, ready, load, setActive, byId, named, create, update, remove }
})
