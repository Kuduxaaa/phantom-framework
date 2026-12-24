/**
 * The download URL of a filtered asset export (`GET /assets/export`):
 * the list filters repeat as query parameters; sorting and paging do not
 * apply to an export. Pure function.
 */

import { API_BASE } from '@/api/http'
import type { AssetQuery } from '@/api/assetTypes'

/**
 * The export URL of a filtered inventory.
 */
export function exportUrl(query: AssetQuery, format: 'json' | 'csv' | 'cyclonedx', reveal: boolean): string {
  const params = new URLSearchParams({ format, reveal: String(reveal) })

  for (const [key, value] of Object.entries(query)) {
    if (key === 'sort' || key === 'cursor' || key === 'limit' || value === undefined) continue

    for (const item of Array.isArray(value) ? value : [value]) {
      params.append(key, String(item))
    }
  }

  const path = `${API_BASE}/assets/export`

  return `${path}?${params.toString()}`
}
