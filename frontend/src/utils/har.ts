/**
 * Pure helpers for HAR import and export: the export link for the
 * current filters or a selection, and summaries of an import preview.
 */

import { API_BASE } from '@/api/http'
import type { HarImportResult } from '@/api/harTypes'
import type { FlowQuery } from '@/api/resources'

export const HAR_ID_LIMIT = 1000

export interface HarExportScope {
  query: FlowQuery
  ids:   number[]
}

/**
 * Link of `GET /flows/export.har`. A selection exports by ids and
 * ignores the filters; otherwise the filters apply. `reveal` always
 * states the user's choice under the export policy.
 */
export function harExportUrl(scope: HarExportScope, reveal: boolean): string {
  const params = new URLSearchParams()

  if (scope.ids.length) {
    scope.ids.slice(0, HAR_ID_LIMIT).forEach((id) => params.append('ids', String(id)))
  } else {
    for (const [key, value] of Object.entries(scope.query)) {
      if (key === 'limit' || key === 'before_id' || value === undefined || value === null || value === '') {
        continue
      }

      for (const item of Array.isArray(value) ? value : [value]) {
        params.append(key, String(item))
      }
    }
  }

  params.set('reveal', String(reveal))

  const path = `${API_BASE}/flows/export.har`

  return `${path}?${params.toString()}`
}

/**
 * Link of `GET /flows/export.har/review`: the same selection, nothing
 * exported.
 */
export function harReviewUrl(scope: HarExportScope): string {
  const params = new URL(harExportUrl(scope, false), 'http://local').searchParams

  params.delete('reveal')

  const path = `${API_BASE}/flows/export.har/review`

  return `${path}?${params.toString()}`
}

/**
 * What an export covers, for menu labels.
 */
export function harScopeLabel(scope: HarExportScope, filtered: boolean): string {
  if (scope.ids.length) {
    return `${scope.ids.length.toLocaleString()} selected ${scope.ids.length === 1 ? 'request' : 'requests'}`
  }

  return filtered ? 'Requests matching the filters' : 'The whole history'
}

/**
 * Skip reasons, most frequent first.
 */
export function skipReasons(result: HarImportResult): { reason: string; count: number }[] {
  return Object.entries(result.skip_reasons)
    .map(([reason, count]) => ({ reason, count }))
    .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason))
}

/**
 * How many flows an import would store with the chosen option.
 */
export function importCount(result: HarImportResult, inScopeOnly: boolean): number {
  return inScopeOnly ? result.in_scope : result.valid
}

/**
 * Whether a file looks like a HAR by its name or type.
 */
export function looksLikeHar(file: File): boolean {
  return /\.har$/i.test(file.name) || /json/i.test(file.type) || /\.json$/i.test(file.name)
}
