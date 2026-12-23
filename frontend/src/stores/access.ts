/**
 * Access checks of the active vault: the list shown in the proxy
 * sidebar, the open check with its rows, and a pending selection waiting
 * to be set up. `fromSelection` carries chosen history requests in and
 * bumps `focusTick`, which the proxy page watches to switch to the tool.
 *
 * The backend owns every check. `access.updated` keeps summaries and the
 * open check's progress current; `access.row` marks that a row changed,
 * which reloads the open check at most a few times a second. Events carry
 * only ids and counts.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { accessApi } from '@/api/resources'
import type { AccessCheck, AccessCheckCreate, AccessCheckSummary, AccessRow } from '@/api/accessTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

export interface PendingSelection {
  flowIds: number[]
}

export const useAccessStore = defineStore('access', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const checks = ref<AccessCheckSummary[]>([])
  const activeId = ref<number | null>(null)
  const current = ref<AccessCheck | null>(null)
  const pending = ref<PendingSelection | null>(null)
  const loading = ref<boolean>(false)
  const focusTick = ref<number>(0)

  const vaultId = computed<number | null>(() => vaults.activeId)
  const running = computed<number>(() => checks.value.filter((check) => check.status === 'running').length)

  let reloadTimer = 0

  function requireVault(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    const id = vaultId.value

    if (id === null) {
      checks.value = []

      return
    }

    loading.value = true

    try {
      checks.value = await accessApi.list(id)
    } catch (error) {
      ui.fail(error)
    } finally {
      loading.value = false
    }
  }

  function upsert(summary: AccessCheckSummary): void {
    const index = checks.value.findIndex((check) => check.id === summary.id)

    checks.value = index >= 0
      ? checks.value.map((check) => (check.id === summary.id ? { ...check, ...summary } : check))
      : [summary, ...checks.value]

    if (current.value?.id === summary.id) {
      current.value = { ...current.value, ...summary, rows: current.value.rows }
    }
  }

  async function open(id: number | null): Promise<void> {
    activeId.value = id
    pending.value = null

    if (id === null) {
      current.value = null

      return
    }

    try {
      const check = await accessApi.get(requireVault(), id)

      if (activeId.value === id) {
        current.value = check
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  function reloadSoon(): void {
    if (reloadTimer) {
      return
    }

    reloadTimer = window.setTimeout(() => {
      reloadTimer = 0

      if (activeId.value !== null) {
        void refresh(activeId.value)
      }
    }, 400)
  }

  async function refresh(id: number): Promise<void> {
    try {
      const check = await accessApi.get(requireVault(), id)

      if (activeId.value === id) {
        current.value = check
      }
    } catch {
      /* a deleted check is handled by access.updated */
    }
  }

  /**
   * Show the setup screen for a selection of history requests.
   */
  function fromSelection(flowIds: number[]): void {
    pending.value = { flowIds }
    activeId.value = null
    current.value = null
    focusTick.value += 1
  }

  async function start(input: AccessCheckCreate): Promise<AccessCheck | null> {
    try {
      const check = await accessApi.create(requireVault(), input)

      upsert(check)
      pending.value = null
      activeId.value = check.id
      current.value = check

      return check
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  async function cancel(id: number): Promise<void> {
    try {
      upsert(await accessApi.cancel(requireVault(), id))
    } catch (error) {
      ui.fail(error)
    }
  }

  async function rerun(id: number): Promise<void> {
    try {
      const check = await accessApi.rerun(requireVault(), id)

      upsert(check)
      activeId.value = check.id
      current.value = check
      ui.notify('Running again')
    } catch (error) {
      ui.fail(error)
    }
  }

  async function remove(id: number): Promise<void> {
    try {
      await accessApi.remove(requireVault(), id)
      forget(id)
      ui.notify('Check deleted')
    } catch (error) {
      ui.fail(error)
    }
  }

  async function recordFinding(row: AccessRow, account: string | null): Promise<number | null> {
    try {
      const result = await accessApi.recordFinding(requireVault(), requireCheck(), row.id, account)

      patchRow(result.row)
      ui.notify('Finding recorded')

      return result.finding_id
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  async function setExpected(row: AccessRow, expected: boolean): Promise<void> {
    try {
      const check = requireCheck()
      const updated = expected
        ? await accessApi.markExpected(requireVault(), check, row.id)
        : await accessApi.clearExpected(requireVault(), check, row.id)

      patchRow(updated)
      void refresh(check)
    } catch (error) {
      ui.fail(error)
    }
  }

  function requireCheck(): number {
    if (activeId.value === null) {
      throw new Error('No check is open')
    }

    return activeId.value
  }

  function patchRow(row: AccessRow): void {
    if (current.value) {
      current.value = { ...current.value, rows: current.value.rows.map((item) => (item.id === row.id ? row : item)) }
    }
  }

  function forget(id: number): void {
    checks.value = checks.value.filter((check) => check.id !== id)

    if (activeId.value === id) {
      activeId.value = null
      current.value = null
    }
  }

  realtime.on('access.updated', (message) => {
    const data = message.data as { action: string; check: AccessCheckSummary & { counts?: Record<string, number> } }

    if (data.action === 'deleted') {
      forget(data.check.id)

      return
    }

    const known = checks.value.find((check) => check.id === data.check.id)

    upsert(known ? { ...known, ...data.check } : (data.check as AccessCheckSummary))

    if (data.check.id === activeId.value && data.check.status !== 'running') {
      void refresh(data.check.id)
    }
  })

  realtime.on('access.row', (message) => {
    const data = message.data as { check_id: number }

    if (data.check_id === activeId.value) {
      reloadSoon()
    }
  })

  watch(vaultId, () => {
    activeId.value = null
    current.value = null
    pending.value = null
    void load()
  }, { immediate: true })

  return {
    checks, activeId, current, pending, loading, focusTick, running,
    requireVault, load, open, fromSelection, start, cancel, rerun, remove, recordFinding, setExpected, upsert,
  }
})
