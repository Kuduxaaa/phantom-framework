/**
 * The list of reports: search over title, template and details, most
 * recently changed first.
 */

import type { ReportSummary } from '@/api/reportTypes'
import { TEMPLATE_LABELS } from './kinds'

/**
 * Whether every word of the search appears in the report's title,
 * template or details.
 */
export function matchesReport(report: ReportSummary, search: string): boolean {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean)

  if (!words.length) {
    return true
  }

  const haystack = [
    report.title,
    TEMPLATE_LABELS[report.template],
    report.meta.client,
    report.meta.program,
    report.meta.tester,
    report.branding.org_name,
  ].filter(Boolean).join(' ').toLowerCase()

  return words.every((word) => haystack.includes(word))
}

function changed(report: ReportSummary): number {
  return Date.parse(report.updated_at ?? report.created_at ?? '') || 0
}

/**
 * The matching reports, the last changed first.
 */
export function recentReports(reports: ReportSummary[], search = ''): ReportSummary[] {
  return reports.filter((report) => matchesReport(report, search)).sort((a, b) => changed(b) - changed(a))
}
