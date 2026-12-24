/**
 * The workspace the research lives in, which the backend calls a vault.
 *
 * There is one, made by itself and general: no domain, and an empty scope
 * until the user adds rules. The interface does not ask which.
 * An older installation may hold several: the last one opened is
 * remembered in localStorage, and changing it re-subscribes the realtime
 * channel and reloads every store that depends on it.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { toVault } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { systemApi, vaultsApi } from '@/api/resources'
import type { ProxyStatus, SystemInfo, Vault as VaultDto, VaultInput } from '@/api/types'
import type { Vault } from '@/types'

const ACTIVE_KEY = 'phantom.activeVault'

function rememberedVault(): number | null {
  const value = Number(window.localStorage.getItem(ACTIVE_KEY))

  return Number.isFinite(value) && value > 0 ? value : null
}

export const useVaultsStore = defineStore('vaults', () => {
  const items = ref<Vault[]>([])
  const activeId = ref<number | null>(null)
  const loaded = ref(false)
  const error = ref<string | null>(null)
  const system = ref<SystemInfo | null>(null)

  const active = computed<Vault | undefined>(() => items.value.find((vault) => vault.id === activeId.value))

  let loading: Promise<void> | null = null

  /**
   * Load the workspace and restore the last active one, making one when
   * there is none: also when the backend only answers after a reconnect.
   */
  function load(): Promise<void> {
    loading ??= fetchAll().finally(() => {
      loading = null
    })

    return loading
  }

  async function fetchAll(): Promise<void> {
    try {
      const [list, info] = await Promise.all([vaultsApi.list(), systemApi.info()])

      items.value = list.map(toVault)
      system.value = info
      error.value = null

      const remembered = items.value.find((vault) => vault.id === rememberedVault())
      setActive(remembered?.id ?? items.value[0]?.id ?? null)

      if (!items.value.length) {
        await createEmpty()
      }
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : 'Cannot load your research'
    } finally {
      loaded.value = true
    }
  }

  function setActive(id: number | null): void {
    activeId.value = id
    realtime.subscribe(id)

    if (id === null) {
      window.localStorage.removeItem(ACTIVE_KEY)
    } else {
      window.localStorage.setItem(ACTIVE_KEY, String(id))
    }
  }

  async function create(input: VaultInput): Promise<Vault> {
    const vault = toVault(await vaultsApi.create(input))

    upsert(vault)
    setActive(vault.id)

    return vault
  }

  async function update(id: number, input: Partial<VaultInput>): Promise<Vault> {
    const vault = toVault(await vaultsApi.update(id, input))
    upsert(vault)

    return vault
  }

  /**
   * Delete a workspace with its research. The last one is replaced by an
   * empty one, so there is always a place to work in.
   */
  async function remove(id: number): Promise<void> {
    await vaultsApi.remove(id)
    drop(id)

    if (!items.value.length) {
      await createEmpty()
    }
  }

  /**
   * Make the workspace of an installation that has none.
   */
  function createEmpty(): Promise<Vault> {
    return create({ name: 'Research' })
  }

  async function refresh(id: number): Promise<void> {
    try {
      upsert(toVault(await vaultsApi.get(id)))
    } catch {
      return
    }
  }

  function upsert(vault: Vault): void {
    const index = items.value.findIndex((item) => item.id === vault.id)

    if (index === -1) {
      items.value.push(vault)
      items.value.sort((a, b) => a.name.localeCompare(b.name))
    } else {
      items.value[index] = vault
    }
  }

  function drop(id: number): void {
    items.value = items.value.filter((vault) => vault.id !== id)

    if (activeId.value === id) {
      setActive(items.value[0]?.id ?? null)
    }
  }

  let refreshTimer: number | undefined

  /**
   * Refresh the active vault's statistics at most once per second while
   * events keep arriving (a scan can produce many in a burst).
   */
  function scheduleRefresh(id: number): void {
    window.clearTimeout(refreshTimer)
    refreshTimer = window.setTimeout(() => void refresh(id), 1000)
  }

  realtime.on('vault.created', (m) => upsert(toVault(m.data as VaultDto)))
  realtime.on('vault.updated', (m) => upsert(toVault(m.data as VaultDto)))
  realtime.on('vault.deleted', (m) => drop((m.data as { id: number }).id))

  for (const type of ['target.created', 'target.deleted', 'finding.created', 'finding.updated', 'finding.deleted', 'scan.updated']) {
    realtime.on(type, (m) => {
      if (m.vault_id !== null && m.vault_id === activeId.value) {
        scheduleRefresh(m.vault_id)
      }
    })
  }

  realtime.on('proxy.status', (m) => {
    if (system.value) {
      system.value.proxy = m.data as ProxyStatus
    }
  })

  realtime.on('reconnected', () => void load())

  return { items, activeId, active, loaded, error, system, load, setActive, create, createEmpty, update, remove, refresh, upsert }
})
