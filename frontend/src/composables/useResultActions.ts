/**
 * What can be done with one Intruder result: open it in Repeater,
 * compare it with the attack's base request, save it to history, add its
 * payloads to a collection, record a finding from it, and export the
 * results under the export policy (probed first, like HAR).
 */

import { computed, ref, type Ref } from 'vue'
import { probe } from '@/api/http'
import type { Attack, AttackResultDetail, ResultQuery } from '@/api/intruderTypes'
import { intruderApi, proxyApi } from '@/api/resources'
import type { FlowDetail } from '@/api/types'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { useComparerStore } from '@/stores/comparer'
import { useIntruderStore } from '@/stores/intruder'
import { useRedactionStore } from '@/stores/redaction'
import { useUiStore } from '@/stores/ui'
import { resultsExportUrl } from '@/utils/intruderQuery'
import { findingPrefill, resultAsFlow } from '@/utils/intruderResults'

export interface ResultActionHandlers {
  repeat:   (flow: FlowDetail) => void
  compared: () => void
}

export function useResultActions(attack: Ref<Attack | null>, handlers: ResultActionHandlers) {
  const intruder = useIntruderStore()
  const comparer = useComparerStore()
  const redaction = useRedactionStore()
  const payloads = usePayloadActions()
  const ui = useUiStore()

  const exporting = ref<boolean>(false)
  const canReveal = computed<boolean>(() => (redaction.policy?.export.mode ?? 'redact') !== 'redact')

  async function detailOf(index: number): Promise<AttackResultDetail | null> {
    if (!attack.value) {
      return null
    }

    try {
      return await intruderApi.result(attack.value.id, index)
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  async function repeat(index: number): Promise<void> {
    const detail = await detailOf(index)

    if (detail && attack.value) {
      handlers.repeat(resultAsFlow(detail, attack.value))
    }
  }

  async function compare(index: number): Promise<void> {
    const detail = await detailOf(index)
    const current = attack.value

    if (!detail || !current) {
      return
    }

    if (current.source_flow_id !== null) {
      try {
        await comparer.place(await proxyApi.flow(current.source_flow_id), 'left')
      } catch {
        ui.notify('The base request is no longer in history; compare it with another result')
      }
    }

    await comparer.place(resultAsFlow(detail, current), current.source_flow_id !== null ? 'right' : undefined)
    handlers.compared()
  }

  async function save(index: number): Promise<void> {
    if (!attack.value) {
      return
    }

    try {
      const flow = await intruderApi.saveResult(attack.value.id, index)

      ui.notify(`Saved request #${index} to history as flow #${flow.id}`)
    } catch (error) {
      ui.fail(error)
    }
  }

  async function addPayloads(index: number, collectionId: number, values: string[]): Promise<void> {
    if (values.length) {
      await payloads.append(collectionId, { items: values, source: { kind: 'manual' } })
    } else {
      ui.notify(`Request #${index} has no payload to add`)
    }
  }

  async function recordFinding(index: number): Promise<void> {
    const detail = await detailOf(index)

    if (detail && attack.value) {
      ui.open('finding', { prefill: findingPrefill(detail, attack.value) })
    }
  }

  async function exportResults(format: 'csv' | 'jsonl', query: ResultQuery, reveal: boolean): Promise<void> {
    if (!attack.value || exporting.value) {
      return
    }

    const url = resultsExportUrl(attack.value.id, format, query, reveal)

    exporting.value = true

    try {
      const headers = await probe(url)
      const link = document.createElement('a')

      link.href = url
      link.download = ''
      link.rel = 'noopener'
      link.click()

      ui.notify(`Exporting results as ${format === 'csv' ? 'CSV' : 'JSON lines'}${headers.get('x-phantom-redacted') === 'true' ? ', secrets masked' : ''}`)
    } catch (error) {
      ui.fail(error)
    } finally {
      exporting.value = false
    }
  }

  return { exporting, canReveal, recent: payloads.recent, repeat, compare, save, addPayloads, recordFinding, exportResults, loadPolicy: () => redaction.ensure() }
}

export type ResultActions = ReturnType<typeof useResultActions>
