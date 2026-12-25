/**
 * Result filters of an attack as a backend query, and the export link
 * for the same filters.
 */

import { API_BASE } from '@/api/http'
import type { ResultQuery, ResultSort } from '@/api/intruderTypes'

export interface ResultFilters {
  status:  string
  matched: boolean
  errors:  boolean
  search:  string
}

export const EMPTY_FILTERS: ResultFilters = { status: '', matched: false, errors: false, search: '' }

/**
 * Status codes typed by the user ("200, 302 0"); 0 means no response.
 */
export function parseStatuses(input: string): number[] {
  return [...new Set(input.split(/[\s,]+/).filter((part) => /^\d{1,3}$/.test(part)).map(Number))]
    .filter((code) => code === 0 || (code >= 100 && code <= 599))
}

/**
 * What was typed as a status but is not one ("abc", "999").
 */
export function wrongStatuses(input: string): string[] {
  return input.split(/[\s,]+/).filter((part) => part && !parseStatuses(part).length)
}

/**
 * Whether any filter narrows the results.
 */
export function isFiltered(filters: ResultFilters): boolean {
  return Boolean(parseStatuses(filters.status).length || filters.matched || filters.errors || filters.search.trim())
}

/**
 * Query of `GET .../results` for the filters and sort.
 */
export function resultQuery(filters: ResultFilters, sort: ResultSort, order: 'asc' | 'desc'): ResultQuery {
  const query: ResultQuery = { sort, order }
  const statuses = parseStatuses(filters.status)

  if (statuses.length) {
    query.status = statuses
  }

  if (filters.matched) {
    query.matched = true
  }

  if (filters.errors) {
    query.error = true
  }

  if (filters.search.trim()) {
    query.search = filters.search.trim()
  }

  return query
}

/**
 * Link of the results export with the same filters; `reveal` always
 * states the choice under the export policy.
 */
export function resultsExportUrl(attackId: number, format: 'csv' | 'jsonl', query: ResultQuery, reveal: boolean): string {
  const params = new URLSearchParams({ format })

  for (const [key, value] of Object.entries(query)) {
    if (key === 'after' || key === 'limit' || key === 'sort' || key === 'order' || value === undefined) {
      continue
    }

    for (const item of Array.isArray(value) ? value : [value]) {
      params.append(key, String(item))
    }
  }

  params.set('reveal', String(reveal))

  const path = `${API_BASE}/attacks/${attackId}/results/export`

  return `${path}?${params.toString()}`
}
