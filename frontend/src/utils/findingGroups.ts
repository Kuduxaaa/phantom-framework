/**
 * Findings of the same weakness as one entry: "Broken access control" in
 * eight places is one problem to look at, not eight rows that read the
 * same. A title of the form "Weakness: what happened" gives the group its
 * name and each place its own detail; other titles group only when equal.
 */

import type { Finding, Severity } from '@/types'
import { SEVERITY_ORDER, sortFindings } from './findingView'
import { maskUrl } from './secrets'

export interface FindingGroup {
  key:      string
  name:     string
  cwe:      string | null
  severity: Severity
  findings: Finding[]
}

export interface FindingPlace {
  path:   string
  origin: string
}

const TITLE = /^([^:]{3,60}): (.+)$/

function weakness(finding: Pick<Finding, 'title'>): string {
  return TITLE.exec(finding.title)?.[1] ?? finding.title
}

/**
 * Groups in the order of their worst finding; findings keep the order of
 * the findings page inside them.
 */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const groups = new Map<string, FindingGroup>()

  for (const finding of sortFindings(findings)) {
    const name = weakness(finding)
    const key = `${finding.cwe_id ?? ''}|${name.toLowerCase()}`
    const group = groups.get(key)

    if (group) {
      group.findings.push(finding)
    } else {
      groups.set(key, { key, name, cwe: finding.cwe_id ?? null, severity: finding.severity, findings: [finding] })
    }
  }

  return [...groups.values()].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.findings.length - a.findings.length)
}

const FIRST = 5

/**
 * The places of a weakness to show before the rest is asked for. One
 * place is never left out: its own line takes no more room than the
 * button would.
 */
export function shownPlaces(group: FindingGroup, whole: boolean): Finding[] {
  return whole || group.findings.length <= FIRST + 1 ? group.findings : group.findings.slice(0, FIRST)
}

/**
 * The origin every place of a weakness shares, or null when they differ.
 */
export function sharedOrigin(group: FindingGroup): string | null {
  const [first, ...rest] = group.findings.map((finding) => findingPlace(finding).origin)

  return first && rest.every((origin) => origin === first) ? first : null
}

/**
 * Where a finding is: the path, and the origin that serves it. A
 * package (`pkg:npm/lodash@4.17.11`) or a source file has no origin; its
 * target is named.
 */
export function findingPlace(finding: Pick<Finding, 'affected_url' | 'target_identifier'>): FindingPlace {
  try {
    const url = new URL(maskUrl(finding.affected_url))

    return { path: `${url.pathname}${url.search}`, origin: url.host ? url.origin : finding.target_identifier ?? '' }
  } catch {
    return finding.affected_url ? { path: maskUrl(finding.affected_url), origin: finding.target_identifier ?? '' } : { path: finding.target_identifier ?? '', origin: '' }
  }
}

/**
 * What the title says beyond the weakness, without the request it ends
 * with (the place says that).
 */
export function findingDetail(finding: Pick<Finding, 'title'>): string {
  const detail = TITLE.exec(finding.title)?.[2] ?? ''

  return detail.replace(/(^| )[A-Z]{3,7} \S+$/, '').replace(/^the account /, '')
}

/**
 * How many findings there are of each severity, worst first, without the
 * empty ones.
 */
export function severityMix(findings: Pick<Finding, 'severity'>[]): { severity: Severity; count: number }[] {
  return (Object.keys(SEVERITY_ORDER) as Severity[])
    .map((severity) => ({ severity, count: findings.filter((finding) => finding.severity === severity).length }))
    .filter((part) => part.count > 0)
}
