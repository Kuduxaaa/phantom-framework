/**
 * Pure helpers for the findings page and inspector: ordering, search,
 * triage options, references, the timeline and evidence text.
 */

import { t } from '@/i18n'
import { shellQuote } from './httpMessage'
import type { FindingChange } from '@/api/types'
import type { EvidenceMatch, Finding, FindingStatus, Severity } from '@/types'

export const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH:     1,
  MEDIUM:   2,
  LOW:      3,
  INFO:     4,
}

export const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH',     label: 'High' },
  { value: 'MEDIUM',   label: 'Medium' },
  { value: 'LOW',      label: 'Low' },
  { value: 'INFO',     label: 'Info' },
]

export const CONFIDENCES = ['tentative', 'firm', 'certain'] as const

export function confidenceLabel(value: Finding['confidence']): string {
  return t(`findings.confidence.${value}`)
}

const SOURCE_LABEL: Record<Finding['source'], string> = {
  scan:   'Found by a scan',
  manual: 'Recorded by hand',
  agent:  'Recorded by an agent',
  import: 'Imported',
}

/**
 * How a finding arrived, in words.
 */
export function sourceLabel(finding: Pick<Finding, 'source' | 'scan_id'>): string {
  return finding.source === 'scan' && finding.scan_id !== null ? `${SOURCE_LABEL.scan} (#${finding.scan_id})` : SOURCE_LABEL[finding.source]
}

export const STATUS_OPTIONS = [
  { value: 'SUSPECTED',      label: 'Suspected' },
  { value: 'NEW',            label: 'New' },
  { value: 'TRIAGING',       label: 'Triaging' },
  { value: 'VALIDATED',      label: 'Validated' },
  { value: 'REPORTED',       label: 'Reported' },
  { value: 'ACCEPTED',       label: 'Accepted' },
  { value: 'RESOLVED',       label: 'Resolved' },
  { value: 'DUPLICATE',      label: 'Duplicate' },
  { value: 'FALSE_POSITIVE', label: 'False positive' },
  { value: 'WONT_FIX',       label: "Won't fix" },
  { value: 'REOPENED',       label: 'Reopened' },
]

const SETTLED: FindingStatus[] = ['REPORTED', 'ACCEPTED', 'RESOLVED', 'DUPLICATE', 'FALSE_POSITIVE', 'WONT_FIX']

/**
 * Whether a finding still needs work here: not reported and not closed.
 * Every page counts open findings with this.
 */
export function isOpenFinding(finding: Pick<Finding, 'status'>): boolean {
  return !SETTLED.includes(finding.status)
}

export interface FindingReference {
  label: string
  href:  string
}

export interface FindingEvent {
  at:   Date
  who:  string
  text: string
}

export function statusLabel(status: FindingStatus): string {
  return STATUS_OPTIONS.find((option) => option.value === status)?.label ?? status.toLowerCase()
}

/**
 * Most severe first, then newest first.
 */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.id - a.id)
}

/**
 * Findings whose title, URL, target, CWE or signature contain the text.
 */
export function searchFindings(findings: Finding[], query: string): Finding[] {
  const needle = query.trim().toLowerCase()

  if (!needle) {
    return findings
  }

  return findings.filter((finding) =>
    [finding.title, finding.affected_url, finding.target_identifier, finding.cwe_id, finding.signature_id]
      .some((value) => value?.toLowerCase().includes(needle)),
  )
}

/**
 * Counts for the page's pulse row; the validated ones are among the open.
 */
export function findingTotals(findings: Finding[]): { open: number; validated: number; reported: number } {
  return {
    open:      findings.filter(isOpenFinding).length,
    validated: findings.filter((finding) => finding.status === 'VALIDATED').length,
    reported:  findings.filter((finding) => finding.status === 'REPORTED' || finding.status === 'ACCEPTED').length,
  }
}

/**
 * Links derived from the finding's CWE and CVE identifiers.
 */
export function findingReferences(finding: Pick<Finding, 'cwe_id' | 'cve_id'>): FindingReference[] {
  const refs: FindingReference[] = []
  const cwe = finding.cwe_id?.match(/\d+/)?.[0]

  if (cwe) {
    refs.push({ label: `CWE-${cwe}`, href: `https://cwe.mitre.org/data/definitions/${cwe}.html` })
  }

  if (finding.cve_id) {
    refs.push({ label: finding.cve_id, href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(finding.cve_id)}` })
  }

  return refs
}

/**
 * Timeline from the timestamps the backend records, newest first.
 */
export function findingTimeline(finding: Finding): FindingEvent[] {
  const events: FindingEvent[] = [{
    at:   finding.created_at,
    who:  finding.scan_id !== null ? `scan #${finding.scan_id}` : 'manual',
    text: 'Finding recorded',
  }]

  if (finding.updated_at && finding.updated_at.getTime() - finding.created_at.getTime() > 1000) {
    events.push({ at: finding.updated_at, who: 'triage', text: `Last updated · ${statusLabel(finding.status)}` })
  }

  if (finding.reported_at) {
    events.push({ at: finding.reported_at, who: 'triage', text: 'Marked as reported' })
  }

  return events.sort((a, b) => b.at.getTime() - a.at.getTime())
}

const FIELD_LABEL: Record<FindingChange['field'], string> = {
  status:    'Status',
  severity:  'Severity',
  cvss:      'CVSS',
  rationale: 'Severity rationale',
  assignee:  'Assignee',
  duplicate: 'Duplicate of',
  confidence: 'Confidence',
  due:        'Fix due',
  risk:       'Risk',
  retest:     'Re-test',
}

/**
 * A timeline entry for one recorded change.
 */
export function changeEvent(change: FindingChange): FindingEvent {
  const label = FIELD_LABEL[change.field]
  const text = change.field === 'rationale'
    ? `${label} ${change.before ? 'changed' : 'written'}`
    : change.field === 'retest'
      ? `${label}: ${change.after ?? ''}`
      : `${label}: ${(change.before ?? '—').replace(/_/g, ' ')} → ${(change.after ?? '—').replace(/_/g, ' ')}`

  return { at: change.created_at ? new Date(change.created_at) : new Date(0), who: change.actor, text }
}

export function matchTitle(match: EvidenceMatch, index: number): string {
  return `#${index + 1} · ${match.method ?? 'GET'} ${match.status_code ?? ''}`.trim()
}

/**
 * Plain-text request summary of one evidence match.
 */
export function matchBody(match: EvidenceMatch): string {
  const lines = [`${match.method ?? 'GET'} ${match.url ?? '—'}`, ...Object.entries(match.headers ?? {}).map(([name, value]) => `${name}: ${value}`)]

  if (match.status_code !== null && match.status_code !== undefined) {
    lines.push(`HTTP ${match.status_code}`)
  }

  if (match.payload) {
    lines.push('', `payload: ${match.payload}`)
  }

  for (const [name, value] of Object.entries(match.payloads ?? {})) {
    lines.push(`${name}: ${value}`)
  }

  return lines.join('\n')
}

/**
 * A match as a cURL command, with the headers its signature sent. Only
 * GET: a match keeps no body, and a command without it would not repeat
 * the request.
 */
export function matchCurl(match: EvidenceMatch): string | null {
  if (!match.url || (match.method ?? 'GET') !== 'GET') {
    return null
  }

  return ['curl', ...Object.entries(match.headers ?? {}).map(([name, value]) => `-H ${shellQuote(`${name}: ${value}`)}`), shellQuote(match.url)].join(' ')
}

export function extractedEntries(match: EvidenceMatch): [string, string][] {
  const said = (value: unknown): string => (typeof value === 'string' ? value : JSON.stringify(value))

  return Object.entries(match.extracted ?? {}).map(([key, value]) => [key, Array.isArray(value) ? value.map(said).join('\n') : said(value)])
}

/**
 * What a check read from a response that it keeps instead of a match,
 * each as a name and its value in words.
 */
export function observedEntries(finding: Pick<Finding, 'evidence'>): [string, string][] {
  const said = (value: unknown): string => {
    if (Array.isArray(value)) {
      return value.map(said).join(', ')
    }

    return value !== null && typeof value === 'object'
      ? Object.entries(value).map(([name, inner]) => `${name}: ${said(inner)}`).join('; ')
      : String(value)
  }

  return Object.entries(finding.evidence?.headers ?? {}).map(([name, value]) => [name, said(value)])
}

export interface MarkedPart {
  text:   string
  marked: boolean
}

/**
 * A text cut at every place `needle` stands in it; places that touch are
 * one part.
 */
export function markedParts(text: string, needle: string): MarkedPart[] {
  if (!needle) {
    return text ? [{ text, marked: false }] : []
  }

  return text.split(needle)
    .flatMap((part, index) => [...(index ? [{ text: needle, marked: true }] : []), { text: part, marked: false }])
    .filter((part) => part.text)
    .reduce<MarkedPart[]>((parts, part) => {
      const last = parts.at(-1)

      return last?.marked && part.marked ? [...parts.slice(0, -1), { text: last.text + part.text, marked: true }] : [...parts, part]
    }, [])
}

/**
 * A finding's title without the request it ends with, for where the
 * address stands beside it.
 */
export function findingHeading(finding: Pick<Finding, 'title' | 'affected_url'>): string {
  return finding.affected_url ? finding.title.replace(/: [A-Z]{3,7} \S+$/, '') : finding.title
}

/**
 * The scope a finding was recorded under, in words, or null when it
 * predates scope snapshots.
 */
export function recordedScope(finding: Pick<Finding, 'scope_version' | 'scope_in' | 'scope_rules'>): string | null {
  if (finding.scope_version === null) return null
  if (finding.scope_rules?.enabled === false) return 'When recorded: scope was off'

  const verdict = finding.scope_in === null ? 'no URL to check' : finding.scope_in ? 'in scope' : 'out of scope'

  return `When recorded: ${verdict} (scope as it was then)`
}

export function scopeRulesTitle(finding: Pick<Finding, 'scope_rules'>): string | undefined {
  const rules = finding.scope_rules

  if (!rules) return undefined
  if (rules.enabled === false) return 'Scope was off'

  return `In: ${rules.in.join(', ') || 'nothing'}\nOut: ${rules.out.join(', ') || 'nothing'}`
}
