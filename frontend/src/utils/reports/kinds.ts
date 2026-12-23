/**
 * The vocabulary of a report as the interface names it: section kinds
 * with their icons, statuses, templates and views.
 */

import type { IconName } from '@/components/icons/icon-paths'
import type { ReportStatus, ReportTemplateName, ReportView, SectionKind } from '@/api/reportTypes'
import { t } from '@/i18n'

export interface KindInfo {
  label: string
  icon:  IconName
  hint:  string
}

export const SECTION_KINDS: Record<SectionKind, KindInfo> = {
  summary:     { label: 'Summary',        icon: 'signature', hint: 'What was found and how bad it is' },
  scope:       { label: 'Scope',          icon: 'target',    hint: 'What was tested and what was not' },
  methodology: { label: 'Methodology',    icon: 'workflow',  hint: 'How the testing was done' },
  findings:    { label: 'Findings table', icon: 'layers',    hint: 'Severity counts and the findings table' },
  finding:     { label: 'Finding',        icon: 'bug',       hint: 'One finding, read live' },
  evidence:    { label: 'Evidence',       icon: 'proxy',     hint: 'Every finding’s requests' },
  impact:      { label: 'Impact',         icon: 'crosshair', hint: 'What an attacker gains' },
  limitations: { label: 'Limitations',    icon: 'lock',      hint: 'What limited the testing' },
  remediation: { label: 'Remediation',    icon: 'check',     hint: 'How to fix it' },
  appendix:    { label: 'Appendix',       icon: 'archive',   hint: 'Sources table with Phantom ids' },
  retest:      { label: 'Retest',         icon: 'refresh',   hint: 'Retest table from finding status' },
  custom:      { label: 'Custom',         icon: 'note',      hint: 'Free Markdown' },
}

/**
 * Kinds offered by "Add section", in report order. Finding sections are
 * added from a finding, so they are listed apart.
 */
export const ADDABLE_KINDS: SectionKind[] = [
  'summary', 'scope', 'methodology', 'findings', 'evidence', 'impact', 'limitations', 'remediation', 'retest', 'appendix', 'custom',
]

/**
 * Sections the executive view keeps; the others render only in the
 * technical view.
 */
export const EXECUTIVE_KINDS: ReadonlySet<SectionKind> = new Set<SectionKind>(['summary', 'findings'])

/**
 * Sections whose tables or lists the backend generates after the body.
 */
export const GENERATED_KINDS: ReadonlySet<SectionKind> = new Set<SectionKind>(['findings', 'remediation', 'evidence', 'retest', 'appendix'])

export const STATUS_LABELS: Record<ReportStatus, string> = {
  draft:     'Draft',
  in_review: 'In review',
  final:     'Final',
}

export const TEMPLATE_LABELS: Record<ReportTemplateName, string> = {
  bug_bounty: 'Bug bounty',
  pentest:    'Pentest',
  executive:  'Executive',
  custom:     'Custom',
}

export const VIEW_OPTIONS: { value: ReportView; label: string }[] = [
  { value: 'technical', label: 'Technical' },
  { value: 'executive', label: 'Executive' },
]

/**
 * Finding statuses a report must not present as real issues, and those
 * not confirmed yet (the backend's validation uses the same sets).
 */
export const REJECTED_STATUSES: ReadonlySet<string> = new Set(['false_positive', 'duplicate'])

export const UNVALIDATED_STATUSES: ReadonlySet<string> = new Set(['new', 'triaging'])

/**
 * Tabs of the studio's side panel.
 */
/**
 * Export formats of a report, in menu order, shared by the header's
 * Export menu and the sidebar row menu.
 */
export const EXPORT_FORMATS: { kind: 'markdown' | 'html' | 'pdf' | 'docx'; label: string }[] = [
  { kind: 'markdown', get label() { return t('menus.report.markdown') } },
  { kind: 'html',     get label() { return t('menus.report.html') } },
  { kind: 'pdf',      get label() { return t('menus.report.pdf') } },
  { kind: 'docx',     get label() { return t('menus.report.docx') } },
]

export type PanelTab = 'validation' | 'comments' | 'files' | 'details'

/**
 * Whether the executive view shows a section.
 */
export function inExecutive(kind: SectionKind): boolean {
  return EXECUTIVE_KINDS.has(kind)
}
