/**
 * Scans of the active workspace with live logs and progress.
 *
 * Status, log lines and progress arrive over the realtime channel; opening
 * a scan backfills its log from the API and merges it with live lines.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { toScan } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { scansApi } from '@/api/resources'
import type { EngineInfo, Scan as ScanDto, ScanChanges, ScanInput, ScanLogLine, ScanProgress } from '@/api/types'
import type { ScanRecord } from '@/types'
import { useWorkspaceStore } from './workspace'

const LOG_LIMIT = 2000

export const useScansStore = defineStore('scans', () => {
  const workspace = useWorkspaceStore()

  const items = ref<ScanRecord[]>([])
  const engines = ref<EngineInfo[]>([])
  const activeId = ref<number | null>(null)
  const loading = ref(false)
  const ready = ref(false)
  const logs = ref<Record<number, ScanLogLine[]>>({})
  const progress = ref<Record<number, Record<string, ScanProgress>>>({})

  const cancelling = ref<number[]>([])

  const active = computed<ScanRecord | undefined>(() => items.value.find((scan) => scan.id === activeId.value))
  const running = computed(() => items.value.filter((scan) => ['QUEUED', 'RUNNING', 'PAUSED'].includes(scan.status)))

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
      const [list, available] = await Promise.all([
        scansApi.list(),
        engines.value.length ? Promise.resolve(engines.value) : scansApi.engines(),
      ])

      items.value = list.map(toScan)
      engines.value = available
      void Promise.all(running.value.filter((scan) => !progress.value[scan.id]).map((scan) => catchUp(scan.id)))
    } finally {
      loading.value = false
      ready.value = true
    }
  }

  /**
   * Read how far a scan under way has come: live messages only tell what
   * happens from now on, and a paused scan sends none.
   */
  async function catchUp(id: number): Promise<void> {
    try {
      const detail = await scansApi.get(id)

      progress.value[id] = { ...detail.progress, ...(progress.value[id] ?? {}) }
    } catch {
      return
    }
  }

  /**
   * Select a scan and backfill its log from the API.
   */
  async function open(id: number): Promise<void> {
    activeId.value = id

    if (!workspace.ready) {
      return
    }

    const detail = await scansApi.get(id)

    logs.value[id] = mergeLog(detail.log, logs.value[id] ?? [])
    progress.value[id] = { ...detail.progress, ...(progress.value[id] ?? {}) }
    upsert(toScan(detail))
  }

  /**
   * Queue the same scan again (scope and rules checked again) and open
   * it; `changes` replaces the settings it names.
   */
  async function rerun(id: number, changes?: ScanChanges): Promise<ScanRecord> {
    const scan = toScan(await scansApi.rerun(id, changes))

    upsert(scan)
    activeId.value = scan.id
    logs.value[scan.id] ??= []

    return scan
  }

  async function create(input: ScanInput): Promise<ScanRecord> {
    const scan = toScan(await scansApi.create(input))

    upsert(scan)
    activeId.value = scan.id
    logs.value[scan.id] ??= []

    return scan
  }

  async function cancel(id: number): Promise<void> {
    if (!cancelling.value.includes(id)) {
      cancelling.value = [...cancelling.value, id]
    }

    upsert(toScan(await scansApi.cancel(id)))
  }

  /**
   * Pause a running scan before its next request, or resume a paused one.
   */
  async function setPaused(id: number, paused: boolean): Promise<void> {
    const scan = toScan(await (paused ? scansApi.pause(id) : scansApi.resume(id)))

    upsert(scan)
  }

  /**
   * Give a scan under way another session; one that waits for it goes on.
   */
  async function setSession(id: number, headers: Record<string, string>): Promise<void> {
    upsert(toScan(await scansApi.setSession(id, headers)))
  }

  async function remove(id: number): Promise<void> {
    await scansApi.remove(id)

    drop(id)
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

    if (!['QUEUED', 'RUNNING', 'PAUSED'].includes(scan.status) && cancelling.value.includes(scan.id)) {
      cancelling.value = cancelling.value.filter((id) => id !== scan.id)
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

  function belongs(): boolean {
    return workspace.ready
  }

  realtime.on('scan.updated', (m) => belongs() && upsert(toScan(m.data as ScanDto)))
  realtime.on('scan.deleted', (m) => belongs() && drop((m.data as { id: number }).id))

  realtime.on('scan.log', (m) => {
    if (!belongs()) {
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
    if (!belongs()) {
      return
    }

    const { scan_id, stage, done, total } = m.data as { scan_id: number; stage: string } & ScanProgress

    progress.value[scan_id] = { ...(progress.value[scan_id] ?? {}), [stage]: { done, total } }
  })

  realtime.on('reconnected', () => void load())

  watch(() => workspace.ready, load, { immediate: true })

  return { items, engines, activeId, active, running, cancelling, loading, ready, logs, progress, load, open, create, rerun, cancel, setPaused, setSession, remove }
})
