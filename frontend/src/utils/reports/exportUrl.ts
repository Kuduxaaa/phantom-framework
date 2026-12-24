/**
 * Download URLs of report exports. The backend applies the export
 * redaction policy: `reveal` is sent only when the policy lets the user
 * choose, `force` only after the user chose to export despite errors.
 */

import { API_BASE } from '@/api/http'
import type { ReportFormat, ReportView } from '@/api/reportTypes'

export interface ExportOptions {
  format:  ReportFormat
  view:    ReportView
  reveal?: boolean | null
  force?:  boolean
  plugin?: { plugin: string; id: string } | null
}

function query(options: ExportOptions): string {
  const params = new URLSearchParams({ format: options.format, view: options.view })

  if (options.plugin) {
    params.set('plugin', options.plugin.plugin)
    params.set('plugin_format', options.plugin.id)
  }

  if (typeof options.reveal === 'boolean') {
    params.set('reveal', String(options.reveal))
  }

  if (options.force) {
    params.set('force', 'true')
  }

  return params.toString()
}

/**
 * The live report as a file.
 */
export function reportExportUrl(reportId: number, options: ExportOptions): string {
  const path = `${API_BASE}/reports/${reportId}/export`

  return `${path}?${query(options)}`
}

/**
 * A frozen snapshot as a file (snapshots are never validated again).
 */
export function snapshotExportUrl(reportId: number, snapshotId: number, options: ExportOptions): string {
  const path = `${API_BASE}/reports/${reportId}/snapshots/${snapshotId}/export`

  return `${path}?${query({ ...options, force: false })}`
}

/**
 * The file name a download answer names (`filename*` in UTF-8 first),
 * without any path.
 */
export function filenameFrom(disposition: string | null, fallback: string): string {
  const encoded = disposition?.match(/filename\*=UTF-8''([^;]+)/i)?.[1]
  const plain = disposition?.match(/filename="([^"]+)"/i)?.[1]

  let name = plain ?? ''

  if (encoded) {
    try {
      name = decodeURIComponent(encoded)
    } catch {
      name = plain ?? ''
    }
  }

  return name.split(/[\\/]/).pop()?.trim() || fallback
}
