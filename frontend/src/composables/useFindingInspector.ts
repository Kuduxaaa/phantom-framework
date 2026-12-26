/**
 * State and triage actions of the finding inspector: the inspected
 * finding, severity and status changes, re-test, a new scan, opening its scan or
 * signature, and delete confirmed in place.
 */

import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { findingsApi } from '@/api/resources'
import type { FindingRetest } from '@/api/types'
import { t } from '@/i18n'
import { useFindingsStore, type FindingPatch } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import type { Finding, FindingStatus, Severity } from '@/types'

export function useFindingInspector() {
  const findings = useFindingsStore()
  const scans = useScansStore()
  const templates = useTemplatesStore()
  const ui = useUiStore()
  const router = useRouter()

  const busy = ref<boolean>(false)
  const confirmingDelete = ref<boolean>(false)
  const retested = ref<FindingRetest | null>(null)
  const retesting = ref<boolean>(false)

  const finding = computed<Finding | null>(() => findings.inspected)

  watch(() => findings.inspectedId, () => {
    confirmingDelete.value = false
    retested.value = null
  })

  /**
   * Apply a change; failures surface as a toast. Resolves to whether it
   * was saved.
   */
  async function patch(change: FindingPatch, message?: string): Promise<boolean> {
    if (!finding.value || busy.value) {
      return false
    }

    busy.value = true

    try {
      await findings.update(finding.value.id, change)

      if (message) {
        ui.notify(message)
      }

      return true
    } catch (error) {
      ui.fail(error)

      return false
    } finally {
      busy.value = false
    }
  }

  function setSeverity(value: string): void {
    void patch({ severity: value as Severity }, t('findings.act.severitySaved'))
  }

  function setStatus(value: string): void {
    void patch({ status: value as FindingStatus }, t('findings.act.statusSaved'))
  }

  function close(): void {
    findings.inspect(null)
  }

  /**
   * Send the finding's recorded request again; the outcome stays with the
   * finding while it is open.
   */
  async function retest(): Promise<void> {
    const id = finding.value?.id

    if (id === undefined || retesting.value) {
      return
    }

    retesting.value = true
    retested.value = null

    try {
      const result = await findingsApi.retest(id)

      if (findings.inspectedId === id) {
        retested.value = result
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      retesting.value = false
    }
  }

  function rescan(): void {
    if (finding.value) {
      ui.open('scan', { targetId: finding.value.target_id })
    }
  }

  async function viewSignature(): Promise<void> {
    const pk = finding.value?.signature_pk

    if (pk === null || pk === undefined) {
      return
    }

    try {
      if (!templates.loaded) {
        await templates.load()
      }

      await templates.setActive(String(pk))
      await router.push('/signatures')
    } catch (error) {
      ui.fail(error)
    }
  }

  async function viewScan(): Promise<void> {
    const scanId = finding.value?.scan_id

    if (scanId === null || scanId === undefined) {
      return
    }

    try {
      await router.push(`/scans/${scanId}`)
    } catch (error) {
      ui.fail(error)
    }
  }

  async function remove(): Promise<void> {
    if (!finding.value || busy.value) {
      return
    }

    busy.value = true

    try {
      await findings.remove(finding.value.id)
      ui.notify(t('findings.act.removed'))
    } catch (error) {
      ui.fail(error)
    } finally {
      busy.value = false
      confirmingDelete.value = false
    }
  }

  return { finding, busy, confirmingDelete, patch, setSeverity, setStatus, close, retest, retested, retesting, rescan, viewSignature, viewScan, remove }
}

export type FindingInspectorState = ReturnType<typeof useFindingInspector>
