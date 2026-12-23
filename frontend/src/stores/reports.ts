/**
 * Reports of the active vault: the list (summaries), the templates and
 * the open report with its sections.
 *
 * The backend owns every report. Changes go through the API and the
 * returned report or section replaces the local copy. `report.updated`
 * keeps the list current and reloads the open report when someone else
 * (an agent, another window) changed it; `report.deleted` drops it.
 */

import { defineStore } from 'pinia'
import { ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { reportsApi } from '@/api/resources'
import type {
  Report, ReportCreate, ReportSection, ReportStatus, ReportSummary, ReportTemplate, ReportUpdate, SectionCreate, SectionUpdate,
} from '@/api/reportTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

const LOCAL_ECHO_MS = 3000

export const useReportsStore = defineStore('reports', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const reports = ref<ReportSummary[]>([])
  const loaded = ref<boolean>(false)
  const loading = ref<boolean>(false)
  const error = ref<string | null>(null)
  const templates = ref<ReportTemplate[]>([])
  const active = ref<Report | null>(null)
  const opening = ref<boolean>(false)
  const lastLocalWrite = ref<number>(0)

  function vaultId(): number {
    if (vaults.activeId === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaults.activeId
  }

  async function load(): Promise<void> {
    if (vaults.activeId === null) {
      reports.value = []

      return
    }

    loading.value = true

    try {
      reports.value = await reportsApi.list(vaults.activeId)
      error.value = null
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      loading.value = false
      loaded.value = true
    }
  }

  async function loadTemplates(): Promise<void> {
    if (vaults.activeId !== null && !templates.value.length) {
      templates.value = await reportsApi.templates(vaults.activeId).catch(() => [])
    }
  }

  function upsert(summary: ReportSummary): void {
    const { sections: _sections, ...plain } = summary as Report
    const index = reports.value.findIndex((report) => report.id === summary.id)

    if (index >= 0) {
      reports.value.splice(index, 1, plain)
    } else {
      reports.value = [plain, ...reports.value]
    }
  }

  function accept(report: Report): Report {
    upsert(report)

    if (active.value?.id === report.id) {
      active.value = report
    }

    return report
  }

  function acceptSection(section: ReportSection): ReportSection {
    if (active.value?.id === section.report_id) {
      const sections = active.value.sections.map((item) => (item.id === section.id ? section : item))

      active.value = { ...active.value, sections: sections.some((item) => item.id === section.id) ? sections : [...sections, section].sort((a, b) => a.position - b.position) }
    }

    return section
  }

  /**
   * Run a write: mark it as ours (so its event does not reload the
   * report) and return the result.
   */
  async function write<T>(run: (vault: number, report: number) => Promise<T>): Promise<T> {
    const report = active.value

    if (!report) {
      throw new Error('Open a report first')
    }

    lastLocalWrite.value = Date.now()

    const result = await run(vaultId(), report.id)

    lastLocalWrite.value = Date.now()

    return result
  }

  async function open(id: number | null): Promise<void> {
    if (id === null) {
      active.value = null

      return
    }

    opening.value = true

    try {
      active.value = await reportsApi.get(vaultId(), id)
    } catch (failure) {
      active.value = null
      ui.fail(failure)
    } finally {
      opening.value = false
    }
  }

  async function create(input: ReportCreate): Promise<Report> {
    const report = await reportsApi.create(vaultId(), input)

    upsert(report)
    active.value = report

    return report
  }

  async function update(input: ReportUpdate): Promise<Report> {
    return accept(await write((vault, report) => reportsApi.update(vault, report, input)))
  }

  /**
   * Move through review. Refusals (409 with validation errors) are
   * thrown for the caller to show.
   */
  async function setStatus(status: ReportStatus, force = false): Promise<Report> {
    return accept(await write((vault, report) => reportsApi.status(vault, report, status, force)))
  }

  async function remove(id: number): Promise<void> {
    await reportsApi.remove(vaultId(), id)
    forget(id)
  }

  async function addSection(input: SectionCreate): Promise<ReportSection> {
    const section = await write((vault, report) => reportsApi.addSection(vault, report, input))

    await reload()

    return section
  }

  async function updateSection(id: number, input: SectionUpdate): Promise<ReportSection> {
    return acceptSection(await write((vault, report) => reportsApi.updateSection(vault, report, id, input)))
  }

  async function restoreRevision(id: number, revisionId: number): Promise<ReportSection> {
    return acceptSection(await write((vault, report) => reportsApi.restoreRevision(vault, report, id, revisionId)))
  }

  async function refreshSection(id: number): Promise<ReportSection> {
    return acceptSection(await write((vault, report) => reportsApi.refreshSection(vault, report, id)))
  }

  async function removeSection(id: number): Promise<void> {
    await write((vault, report) => reportsApi.removeSection(vault, report, id))
    await reload()
  }

  /**
   * Put the sections in a new order; shown at once, undone if refused.
   */
  async function reorder(ids: number[]): Promise<void> {
    const report = active.value

    if (!report) {
      return
    }

    const before = report.sections
    const byId = new Map(before.map((section) => [section.id, section]))

    active.value = { ...report, sections: ids.map((id, position) => ({ ...byId.get(id)!, position })) }

    try {
      accept(await write((vault, id) => reportsApi.reorder(vault, id, ids)))
    } catch (failure) {
      if (active.value?.id === report.id) {
        active.value = { ...active.value, sections: before }
      }

      ui.fail(failure)
    }
  }

  async function reload(): Promise<void> {
    if (active.value) {
      accept(await reportsApi.get(vaultId(), active.value.id))
    }
  }

  function forget(id: number): void {
    reports.value = reports.value.filter((report) => report.id !== id)

    if (active.value?.id === id) {
      active.value = null
    }
  }

  realtime.on('report.updated', (message) => {
    const data = message.data as { action: string; report: ReportSummary }

    if (data.report.vault_id !== vaults.activeId) {
      return
    }

    upsert(data.report)

    const ownEcho = Date.now() - lastLocalWrite.value < LOCAL_ECHO_MS

    if (active.value?.id === data.report.id && !ownEcho && !data.action.startsWith('comment_') && data.action !== 'snapshot_created') {
      void reload().catch(() => undefined)
    } else if (active.value?.id === data.report.id) {
      active.value = { ...active.value, ...data.report, sections: active.value.sections }
    }
  })

  realtime.on('report.deleted', (message) => forget((message.data as { id: number }).id))

  watch(() => vaults.activeId, () => {
    active.value = null
    templates.value = []
    loaded.value = false
    void load()
  })

  return {
    reports, loaded, loading, error, templates, active, opening,
    load, loadTemplates, open, create, update, setStatus, remove, reload,
    addSection, updateSection, refreshSection, restoreRevision, removeSection, reorder,
  }
})
