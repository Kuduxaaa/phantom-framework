/**
 * Scans of the active vault with live logs and progress.
 *
 * Status, log lines and progress arrive over the realtime channel; opening
 * a scan backfills its log from the API and merges it with live lines.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { toScan } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { scansApi } from '@/api/resources'
import type { EngineInfo, Scan as ScanDto, ScanInput, ScanLogLine, ScanProgress } from '@/api/types'
import type { ScanRecord } from '@/types'
import { useVaultsStore } from './vaults'

const LOG_LIMIT = 2000

export const useScansStore = defineStore('scans', () => {
  const vaults = useVaultsStore()

  const items = ref<ScanRecord[]>([])
  const engines = ref<EngineInfo[]>([])
  const activeId = ref<number | null>(null)
  const loading = ref(false)
  const ready = ref(false)
  const logs = ref<Record<number, ScanLogLine[]>>({})
  const progress = ref<Record<number, Record<string, ScanProgress>>>({})

  const active = computed<ScanRecord | undefined>(() => items.value.find((scan) => scan.id === activeId.value))
  const running = computed(() => items.value.filter((scan) => ['QUEUED', 'RUNNING', 'PAUSED'].includes(scan.status)))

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
      logs.value = {}
      progress.value = {}
      loadedVault = vaultId
    }

    if (vaultId === null) {
      return
    }

    loading.value = true

    try {
      const [list, available] = await Promise.all([
        scansApi.list(vaultId),
        engines.value.length ? Promise.resolve(engines.value) : scansApi.engines(),
      ])

      if (vaultId === vaults.activeId) {
        items.value = list.map(toScan)
        engines.value = available
      }
    } finally {
      loading.value = false
      ready.value = vaultId === loadedVault
    }
  }

  /**
   * Select a scan and backfill its log from the API.
   */
  async function open(id: number): Promise<void> {
    activeId.value = id

    const vaultId = vaults.activeId

    if (vaultId === null) {
      return
    }

    const detail = await scansApi.get(vaultId, id)

    if (vaultId !== vaults.activeId) {
      return
    }

    logs.value[id] = mergeLog(detail.log, logs.value[id] ?? [])
    progress.value[id] = { ...detail.progress, ...(progress.value[id] ?? {}) }
    upsert(toScan(detail))
  }

  /**
   * Queue the same scan again (scope and rules checked again) and open it.
   */
  async function rerun(id: number): Promise<ScanRecord> {
    const vaultId = requireVault()
    const scan = toScan(await scansApi.rerun(vaultId, id))

    if (vaultId === vaults.activeId) {
      upsert(scan)
      activeId.value = scan.id
      logs.value[scan.id] ??= []
    }

    return scan
  }

  async function create(input: ScanInput): Promise<ScanRecord> {
    const vaultId = requireVault()
    const scan = toScan(await scansApi.create(vaultId, input))

    if (vaultId === vaults.activeId) {
      upsert(scan)
      activeId.value = scan.id
      logs.value[scan.id] ??= []
    }

    return scan
  }

  async function cancel(id: number): Promise<void> {
    const vaultId = requireVault()
    const scan = toScan(await scansApi.cancel(vaultId, id))

    if (vaultId === vaults.activeId) {
      upsert(scan)
    }
  }

  /**
   * Pause a running scan before its next request, or resume a paused one.
   */
  async function setPaused(id: number, paused: boolean): Promise<void> {
    const vaultId = requireVault()
    const scan = toScan(await (paused ? scansApi.pause(vaultId, id) : scansApi.resume(vaultId, id)))

    if (vaultId === vaults.activeId) {
      upsert(scan)
    }
  }

  async function remove(id: number): Promise<void> {
    const vaultId = requireVault()

    await scansApi.remove(vaultId, id)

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

  /**
   * Merge a log snapshot with lines that already arrived live.
   */
  function mergeLog(snapshot: ScanLogLine[], live: ScanLogLine[]): ScanLogLine[] {
    const seen = new Set(snapshot.map((line) => `${line.ts}|${line.text}`))
    const merged = [...snapshot, ...live.filter((line) => !seen.has(`${line.ts}|${line.text}`))]

    merged.sort((a, b) => a.ts - b.ts)

    return merged.slice(-LOG_LIMIT)
  }

  function upsert(scan: ScanRecord): void {
    const index = items.value.findIndex((item) => item.id === scan.id)

    if (index === -1) {
      items.value.unshift(scan)
    } else {
      items.value[index] = scan
    }
  }

  function drop(id: number): void {
    items.value = items.value.filter((scan) => scan.id !== id)

    delete logs.value[id]
    delete progress.value[id]

    if (activeId.value === id) {
      activeId.value = null
    }
  }

  function belongs(vaultId: number | null): boolean {
    return vaultId !== null && vaultId === vaults.activeId
  }

  realtime.on('scan.updated', (m) => belongs(m.vault_id) && upsert(toScan(m.data as ScanDto)))
  realtime.on('scan.deleted', (m) => belongs(m.vault_id) && drop((m.data as { id: number }).id))

  realtime.on('scan.log', (m) => {
    if (!belongs(m.vault_id)) {
      return
    }

    const { scan_id, ...line } = m.data as ScanLogLine & { scan_id: number }
    const list = (logs.value[scan_id] ??= [])

    list.push(line)

    if (list.length > LOG_LIMIT) {
      list.splice(0, list.length - LOG_LIMIT)
    }
  })

  realtime.on('scan.progress', (m) => {
    if (!belongs(m.vault_id)) {
      return
    }

    const { scan_id, stage, done, total } = m.data as { scan_id: number; stage: string } & ScanProgress

    progress.value[scan_id] = { ...(progress.value[scan_id] ?? {}), [stage]: { done, total } }
  })

  realtime.on('reconnected', () => void load())

  watch(() => vaults.activeId, load, { immediate: true })

  return { items, engines, activeId, active, running, loading, ready, logs, progress, load, open, create, rerun, cancel, setPaused, remove }
})
