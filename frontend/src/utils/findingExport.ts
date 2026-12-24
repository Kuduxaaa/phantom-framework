/**
 * The download URL of a filtered finding export (`GET /findings/export`)
 * from the Findings page filters: `all` sends nothing, `unassigned`
 * becomes `-`. Pure function.
 */

import { API_BASE } from '@/api/http'

export type FindingExportFormat = 'json' | 'csv' | 'sarif'

export interface FindingExportFilters {
  severity: string
  status:   string
  search:   string
}

/**
 * The filter part of an export or review request.
 */
export function exportQuery(filters: FindingExportFilters): Record<string, string> {
  const query: Record<string, string> = {}

  if (filters.severity !== 'all') query.severity = filters.severity
  if (filters.status !== 'all') query.status = filters.status
  if (filters.search.trim()) query.search = filters.search.trim()

  return query
}

export function findingExportUrl(vaultId: number, filters: FindingExportFilters, format: FindingExportFormat, reveal: boolean): string {
  const params = new URLSearchParams({ format, reveal: String(reveal), ...exportQuery(filters) })

  const path = `${API_BASE}/vaults/${vaultId}/findings/export`

  return `${path}?${params.toString()}`
}
