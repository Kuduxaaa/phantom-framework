/**
 * Recon runs of the active vault and the one that is open. The backend
 * owns every run; `recon.updated` keeps summaries current and reloads the
 * open run whenever one of its steps ends.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { reconApi } from '@/api/resources'
import type { ReconRun, ReconSummary } from '@/api/reconTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

export const useReconStore = defineStore('recon', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const items = ref<ReconSummary[]>([])
  const current = ref<ReconRun | null>(null)
  const openId = ref<number | null>(null)
  const ready = ref<boolean>(false)

  const vaultId = computed<number | null>(() => vaults.activeId)

  function requireVault(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    const id = vaultId.value

    if (id === null) {
      return
    }

    try {
      const runs = await reconApi.list(id)

      if (id === vaultId.value) {
        items.value = runs
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      ready.value = id === vaultId.value
    }
  }

  function upsert(run: ReconSummary): void {
    items.value = items.value.some((item) => item.id === run.id)
      ? items.value.map((item) => (item.id === run.id ? { ...item, ...run } : item))
      : [run, ...items.value]
  }

  function forget(id: number): void {
    items.value = items.value.filter((item) => item.id !== id)
  }

  /**
   * Open a run, or none; a run asked for while another loads wins.
   */
  async function open(id: number | null): Promise<void> {
    openId.value = id

    if (current.value?.id !== id) {
      current.value = null
    }

    if (id !== null) {
      const run = await reconApi.get(requireVault(), id)

      if (openId.value === id) {
        current.value = run
      }
    }
  }

  async function start(host: string, active: boolean): Promise<ReconRun> {
    const run = await reconApi.start(requireVault(), { host, active })

    if (!items.value.some((item) => item.id === run.id)) {
      upsert(run)
    }

    return run
  }

  async function cancel(id: number): Promise<void> {
    upsert(await reconApi.cancel(requireVault(), id))
  }

  async function remove(id: number): Promise<void> {
    await reconApi.remove(requireVault(), id)
    forget(id)
  }

  /**
   * Record a conclusion as a finding and return its id.
   */
  async function record(check: string): Promise<number> {
    const run = current.value

    if (run === null) {
      throw new Error('No run is open')
    }

    const { finding_id } = await reconApi.recordFinding(requireVault(), run.id, check)

    if (current.value?.id === run.id) {
      current.value = { ...current.value, checks: current.value.checks.map((item) => (item.id === check ? { ...item, finding_id } : item)) }
    }

    return finding_id
  }

  realtime.on('recon.updated', (message) => {
    const data = message.data as { action: string; run: ReconSummary }

    if (data.action === 'deleted') {
      forget(data.run.id)

      return
    }

    upsert(data.run)

    if (openId.value === data.run.id) {
      open(data.run.id).catch(() => undefined)
    }
  })

  watch(vaultId, () => {
    items.value = []
    current.value = null
    ready.value = false
    void load()
  }, { immediate: true })

  return { items, current, ready, open, start, cancel, remove, record }
})
