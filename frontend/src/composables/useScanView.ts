/**
 * State and actions of the scan page for the active scan: status, timing,
 * stage progress, finding counts from the log, and
 * cancel or delete.
 */

import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import type { ScanLogLine } from '@/api/types'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { ScanRecord, ScanStatus } from '@/types'
import { findingCounts, formatDuration, stagePercent, type StageProgress } from '@/utils/scanView'
import { fmtRel } from '@/utils/time'

export const LIVE: ScanStatus[] = ['QUEUED', 'RUNNING']

function outcome(status: ScanStatus): string {
  return status.charAt(0) + status.slice(1).toLowerCase()
}

export function useScanView() {
  const scans = useScansStore()
  const targets = useTargetsStore()
  const ui = useUiStore()
  const router = useRouter()

  const busy = ref<boolean>(false)
  const confirmingDelete = ref<boolean>(false)
  const now = ref<number>(Date.now())

  let ticker: number | undefined

  const scan = computed<ScanRecord | undefined>(() => scans.active)
  const isLive = computed<boolean>(() => Boolean(scan.value && LIVE.includes(scan.value.status)))
  const isPaused = computed<boolean>(() => scan.value?.status === 'PAUSED')
  const isFinished = computed<boolean>(() => Boolean(scan.value && !isLive.value && !isPaused.value))
  const lines = computed<ScanLogLine[]>(() => (scan.value ? (scans.logs[scan.value.id] ?? []) : []))
  const counts = computed(() => findingCounts(lines.value))

  const stages = computed<StageProgress[]>(() =>
    Object.entries(scan.value ? (scans.progress[scan.value.id] ?? {}) : {}).map(([name, progress]) => ({ name, ...progress })),
  )

  const percent = computed<number>(() => (isFinished.value ? 100 : stagePercent(stages.value)))

  const blockedHosts = computed<string[]>(() => {
    const hosts = scan.value?.summary?.blocked_hosts

    return Array.isArray(hosts) ? (hosts as string[]) : []
  })

  const timing = computed<string>(() => {
    const current = scan.value

    if (!current) {
      return ''
    }

    if (!current.started_at) {
      return `Queued ${fmtRel(current.created_at)}`
    }

    if (isLive.value) {
      return `${formatDuration((now.value - current.started_at.getTime()) / 1000)} so far`
    }

    return `${outcome(current.status)} ${fmtRel(current.completed_at ?? current.started_at)}`
  })

  async function run(action: () => Promise<unknown>, message: string): Promise<void> {
    if (busy.value) {
      return
    }

    busy.value = true

    try {
      await action()
      ui.notify(message)
    } catch (error) {
      ui.fail(error)
    } finally {
      busy.value = false
      confirmingDelete.value = false
    }
  }

  function cancel(): void {
    if (scan.value) {
      void run(() => scans.cancel(scan.value!.id), 'Cancelling scan')
    }
  }

  function pause(): void {
    if (scan.value) {
      void run(() => scans.setPaused(scan.value!.id, true), 'Scan paused · it waits before its next request')
    }
  }

  function resume(): void {
    if (scan.value) {
      void run(() => scans.setPaused(scan.value!.id, false), 'Scan resumed')
    }
  }

  function remove(): void {
    if (scan.value) {
      void run(() => scans.remove(scan.value!.id), 'Scan deleted · its findings were kept')
    }
  }

  function rerun(): void {
    if (scan.value) {
      void run(async () => router.push(`/scans/${(await scans.rerun(scan.value!.id)).id}`), 'Scan queued again with the same settings')
    }
  }

  function newScan(): void {
    ui.open(targets.items.length ? 'scan' : 'target')
  }

  watch(() => scans.activeId, () => {
    confirmingDelete.value = false
  })

  onMounted(() => {
    ticker = window.setInterval(() => {
      if (isLive.value) {
        now.value = Date.now()
      }
    }, 1000)
  })

  onBeforeUnmount(() => window.clearInterval(ticker))

  return {
    scan, isLive, isPaused, isFinished, lines, counts, stages, percent, blockedHosts, timing,
    busy, confirmingDelete, cancel, pause, resume, remove, rerun, newScan,
  }
}

export type ScanViewState = ReturnType<typeof useScanView>
