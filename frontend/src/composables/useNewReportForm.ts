/**
 * State of the new-report flow: the template (step one), then the
 * findings, notes to embed, automatic evidence, title and details (step
 * two). Findings come from the findings store, most severe first; each
 * chosen finding's requests can be picked as its evidence; notes
 * from the notes list. Creating opens the new report.
 */

import { computed, reactive, ref } from 'vue'
import { findingsApi, notesApi } from '@/api/resources'
import type { NoteSummary } from '@/api/notesTypes'
import type { MetaField, ReportMeta, ReportTemplate, ReportTemplateName } from '@/api/reportTypes'
import { useFindingsStore } from '@/stores/findings'
import { useReportsStore } from '@/stores/reports'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Finding, Severity } from '@/types'
import { cleanFields, metaProblems, missingMeta } from '@/utils/reports/details'
import { findingReview } from '@/utils/reports/finding'

export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

const RANK: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }

function emptyMeta(): ReportMeta {
  return { client: '', program: '', tester: '', start_date: '', end_date: '', version: '1.0' }
}

export function useNewReportForm() {
  const reports = useReportsStore()
  const findings = useFindingsStore()
  const workspace = useWorkspaceStore()

  const step = ref<1 | 2>(1)
  const templateName = ref<ReportTemplateName>('bug_bounty')
  const selected = ref<Set<number>>(new Set())
  const search = ref<string>('')
  const notes = ref<NoteSummary[]>([])
  const noteIds = ref<Set<number>>(new Set())
  const autoEvidence = ref<boolean>(true)
  const evidence = ref<Map<number, Set<number>>>(new Map())
  const opened = ref<Set<number>>(new Set())
  const alike = ref<number[][]>([])
  const title = ref<string>('')
  const meta = reactive<ReportMeta>(emptyMeta())
  const submitting = ref<boolean>(false)
  const error = ref<string>('')

  const template = computed<ReportTemplate | null>(() => reports.templates.find((item) => item.name === templateName.value) ?? null)

  const ordered = computed<Finding[]>(() => [...findings.items].sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.id - b.id))

  const visible = computed<Finding[]>(() => {
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean)

    return ordered.value.filter((finding) => {
      const text = `${finding.title} ${finding.target_identifier ?? ''} ${finding.affected_url} ${finding.cwe_id ?? ''}`.toLowerCase()

      return words.every((word) => text.includes(word))
    })
  })

  const counts = computed(() => SEVERITIES.map((severity) => {
    const all = ordered.value.filter((finding) => finding.severity === severity)

    return { severity, total: all.length, chosen: all.filter((finding) => selected.value.has(finding.id)).length }
  }).filter((entry) => entry.total > 0))

  const flagged = computed<Finding[]>(() => ordered.value.filter((finding) => selected.value.has(finding.id) && findingReview(finding.status) === 'rejected'))
  const missing = computed<string[]>(() => missingMeta(template.value?.required_meta ?? [], meta))
  const problems = computed(() => metaProblems(meta))
  const canCreate = computed<boolean>(() => !submitting.value && template.value !== null && !Object.keys(problems.value).length && title.value.length <= 200)

  function reset(start: ReportTemplateName | null, findingId: number | null = null): void {
    step.value = start ? 2 : 1
    templateName.value = start ?? 'bug_bounty'
    selected.value = new Set(findingId === null ? [] : [findingId])
    noteIds.value = new Set()
    search.value = ''
    autoEvidence.value = true
    evidence.value = new Map()
    opened.value = new Set()
    title.value = (findings.items.find((item) => item.id === findingId)?.title ?? '').slice(0, 200)
    Object.assign(meta, emptyMeta())
    error.value = ''
    void loadNotes()
    void loadAlike()
  }

  /**
   * Groups of findings that look like one bug recorded twice.
   */
  async function loadAlike(): Promise<void> {
    alike.value = workspace.ready ? (await findingsApi.duplicates().catch(() => [])).map((group) => group.findings.map((finding) => finding.id)) : []
  }

  /**
   * Titles of the other chosen findings a chosen one looks the same as, so one bug
   * is not reported twice unnoticed.
   */
  function repeats(id: number): string[] {
    const group = selected.value.has(id) ? alike.value.find((ids) => ids.includes(id)) : undefined

    return group ? ordered.value.filter((finding) => finding.id !== id && group.includes(finding.id) && selected.value.has(finding.id)).map((finding) => finding.title) : []
  }

  async function loadNotes(): Promise<void> {
    if (workspace.ready) {
      notes.value = (await notesApi.list({ limit: 100 }).catch(() => ({ items: [] as NoteSummary[] }))).items
    }
  }

  function toggle(set: typeof selected, id: number): void {
    const next = new Set(set.value)

    if (!next.delete(id)) {
      next.add(id)
    }

    set.value = next
  }

  /**
   * Select every finding of a severity, or clear them when all already
   * are.
   */
  function toggleSeverity(severity: Severity): void {
    const ids = ordered.value.filter((finding) => finding.severity === severity).map((finding) => finding.id)
    const all = ids.every((id) => selected.value.has(id))
    const next = new Set(selected.value)

    ids.forEach((id) => (all ? next.delete(id) : next.add(id)))
    selected.value = next
  }

  function toggleVisible(): void {
    const ids = visible.value.map((finding) => finding.id)
    const all = ids.length > 0 && ids.every((id) => selected.value.has(id))
    const next = new Set(selected.value)

    ids.forEach((id) => (all ? next.delete(id) : next.add(id)))
    selected.value = next
  }

  /**
   * The requests picked as one finding's evidence.
   */
  function setEvidence(findingId: number, flowIds: Set<number>): void {
    const next = new Map(evidence.value)

    next.set(findingId, flowIds)
    evidence.value = next
  }

  async function submit(): Promise<boolean> {
    if (!canCreate.value) {
      return false
    }

    submitting.value = true
    error.value = ''

    try {
      await reports.create({
        title:         title.value.trim() || undefined,
        template:      templateName.value,
        finding_ids:   ordered.value.filter((finding) => selected.value.has(finding.id)).map((finding) => finding.id),
        evidence:      [...evidence.value.entries()].filter(([id, flows]) => selected.value.has(id) && flows.size).map(([id, flows]) => ({ finding_id: id, flow_ids: [...flows] })),
        note_ids:      [...noteIds.value],
        auto_evidence: autoEvidence.value,
        meta:          cleanFields<MetaField>({ ...meta }),
      })

      return true
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)

      return false
    } finally {
      submitting.value = false
    }
  }

  return {
    step, templateName, template, selected, search, notes, noteIds, autoEvidence, evidence, opened, title, meta, submitting, error,
    ordered, visible, counts, flagged, missing, problems, canCreate,
    reset, repeats, toggle, toggleSeverity, toggleVisible, setEvidence, submit,
  }
}

export type NewReportForm = ReturnType<typeof useNewReportForm>
