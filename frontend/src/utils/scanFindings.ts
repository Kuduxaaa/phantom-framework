/**
 * The findings of a scan: those it recorded and those it saw again, which
 * an earlier scan may have recorded first.
 */

import type { Finding, ScanRecord } from '@/types'

export function scanFindings(scan: Pick<ScanRecord, 'id' | 'summary'>, findings: Finding[]): Finding[] {
  const observed = Array.isArray(scan.summary?.observed) ? (scan.summary.observed as { finding_id?: number | null }[]) : []
  const seen = new Set(observed.map((item) => item.finding_id))

  return findings.filter((finding) => finding.scan_id === scan.id || seen.has(finding.id))
}
