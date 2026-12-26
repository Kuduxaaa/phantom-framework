/**
 * Column definitions of the HTTP history table and the formatters its
 * cells use. Pure data and functions, no DOM access.
 */

import type { FlowColumn } from '@/composables/useFlowTablePrefs'
import type { ProxyEntry } from '@/types'

export interface FlowColumnMeta {
  label:  string
  size:   number
  min:    number
  align?: 'end'
}

export const COLUMN_META: Record<FlowColumn, FlowColumnMeta> = {
  star:     { label: 'Bookmark', size: 34,  min: 34 },
  tags:     { label: 'Tags',     size: 150, min: 70 },
  id:       { label: '#',        size: 64,  min: 48 },
  method:   { label: 'Method',   size: 86,  min: 64 },
  host:     { label: 'Host',     size: 200, min: 100 },
  path:     { label: 'Path',     size: 320, min: 140 },
  status:   { label: 'Status',   size: 72,  min: 56 },
  mime:     { label: 'Type',     size: 84,  min: 64 },
  size:     { label: 'Size',     size: 80,  min: 56, align: 'end' },
  duration: { label: 'Time',     size: 80,  min: 56, align: 'end' },
  source:   { label: 'Source',   size: 80,  min: 60 },
  time:     { label: 'Captured', size: 96,  min: 72 },
}

/**
 * The host of a request, with its port unless it is a usual one.
 */
export function hostLabel(row: Pick<ProxyEntry, 'host' | 'port'>): string {
  return [80, 443].includes(row.port) ? row.host : `${row.host}:${row.port}`
}

/**
 * The subtype of a MIME type without vendor prefix or structured suffix:
 * `application/vnd+json` becomes `vnd`, `text/x-csv` becomes `csv`.
 */
export function shortMime(mime: string): string {
  if (!mime) {
    return ''
  }

  const sub = mime.split('/')[1] ?? mime

  return sub.replace(/^x-/, '').replace(/\+.*$/, '')
}

/**
 * Local wall-clock time of a capture timestamp, to the second.
 */
export function clock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

/**
 * The value a column sorts by.
 */
export const FLOW_ACCESSORS: Record<FlowColumn, (row: ProxyEntry) => string | number> = {
  star:     (row) => Number(row.bookmarked),
  tags:     (row) => row.tag_ids.length,
  id:       (row) => row.id,
  method:   (row) => row.method,
  host:     (row) => row.host,
  path:     (row) => row.path,
  status:   (row) => row.status,
  mime:     (row) => shortMime(row.mime),
  size:     (row) => row.size,
  duration: (row) => row.dur,
  source:   (row) => row.source,
  time:     (row) => row.ts,
}
