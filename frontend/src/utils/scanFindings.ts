/**
 * The findings of a scan: those it recorded and those it saw again, which
 * an earlier scan may have recorded first. Scans from before dismissed
 * findings kept their number are matched by title and address.
 */

import type { Finding, ScanRecord } from '@/types'

export function scanFindings(scan: Pick<ScanRecord, 'id' | 'summary'>, findings: Finding[]): Finding[] {
  const observed = Array.isArray(scan.summary?.observed) ? (scan.summary.observed as { finding_id?: number | null; title?: string; url?: string | null }[]) : []
  const seen = new Set(observed.map((item) => item.finding_id))
  const place = (title?: string, url?: string | null): string => `${title ?? ''}\n${url ?? ''}`
  const unnumbered = new Set(observed.filter((item) => !item.finding_id && item.title).map((item) => place(item.title, item.url)))

  return findings.filter((finding) => finding.scan_id === scan.id || seen.has(finding.id) || unnumbered.has(place(finding.title, finding.affected_url)))
}
