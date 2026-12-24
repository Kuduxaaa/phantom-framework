/**
 * The research of the scan on the page: read when it opens, kept current
 * by `scan.research` and `bridge.approval` (a burst of events reads it
 * once), and the user's say in it.
 */

import { computed, onScopeDispose, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import type { ScanResearch } from '@/api/researchTypes'
import { bridgeApi, researchApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { ScanRecord } from '@/types'

const SETTLE_MS = 300

export function useScanResearch(scan: () => ScanRecord) {
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const data = ref<ScanResearch | null>(null)
  const busy = ref<boolean>(false)

  let timer: number | null = null

  /**
   * Whether there is anything to show: it is going on, or it left
   * something behind.
   */
  const shown = computed<boolean>(() => Boolean(data.value && (data.value.live || data.value.hypotheses.length || data.value.steps.length)))

  function keep(found: ScanResearch): void {
    if (found.scan_id === scan().id) {
      data.value = found
    }
  }

  async function load(): Promise<void> {
    if (workspace.ready && scan().engines.includes('research')) {
      await researchApi.get(scan().id).then(keep).catch(() => undefined)
    }
  }

  function refresh(): void {
    timer ??= window.setTimeout(() => {
      timer = null
      void load()
    }, SETTLE_MS)
  }

  /**
   * Do something with the running research and show what came of it.
   *
   * @returns Whether it worked.
   */
  async function act(work: (scanId: number) => Promise<ScanResearch>): Promise<boolean> {
    if (!workspace.ready || busy.value) {
      return false
    }

    busy.value = true

    try {
      keep(await work(scan().id))

      return true
    } catch (error) {
      ui.fail(error)
      refresh()

      return false
    } finally {
      busy.value = false
    }
  }

  const say = (text: string) => act((id) => researchApi.say(id, text))
  const change = (hypothesisId: number, action: 'next' | 'drop') => act((id) => researchApi.change(id, hypothesisId, action))
  const answer = (hypothesisId: number, text: string) => act((id) => researchApi.answer(id, hypothesisId, text))

  const decide = (approvalId: number, decision: 'approve' | 'deny') => act(async (id) => {
    await bridgeApi.decide(approvalId, decision)

    return researchApi.get(id)
  })

  const stops = [
    realtime.on('scan.research', (message) => (message.data as { id: number }).id === scan().id && refresh()),
    realtime.on('bridge.approval', () => data.value?.live && refresh()),
    realtime.on('reconnected', refresh),
  ]

  onScopeDispose(() => {
    stops.forEach((stop) => stop())

    if (timer !== null) {
      window.clearTimeout(timer)
    }
  })

  watch(() => [scan().id, scan().status, workspace.ready], ([id], before) => {
    if (before === undefined || before[0] !== id) {
      data.value = null
    }

    void load()
  }, { immediate: true })

  return { data, shown, busy, say, change, answer, decide }
}

export type ScanResearchState = ReturnType<typeof useScanResearch>
