/**
 * How the File Explorer treats each kind of file: its icon, the viewer
 * that opens it, and the URLs of its bytes. Viewers never run what they
 * show: text is shown as text, images and PDFs come from the content
 * route as inline downloads, everything else gets a bounded hex view.
 */

import { API_BASE } from '@/api/http'
import type { FileKind, ResearchFile } from '@/api/fileTypes'
import type { IconName } from '@/components/icons/icon-paths'

export type FileViewer = 'markdown' | 'text' | 'image' | 'pdf' | 'hex'

const ICONS: Record<FileKind, IconName> = {
  markdown:   'note',
  text:       'file',
  image:      'image',
  pdf:        'report',
  archive:    'archive',
  executable: 'shield',
  binary:     'binary',
}

/**
 * Image types a browser shows without running anything; SVG is left out
 * because it can carry script and gets the hex view instead.
 */
const SAFE_IMAGES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp', 'image/x-icon', 'image/avif'])

export function kindIcon(kind: FileKind): IconName {
  return ICONS[kind] ?? 'file'
}

/**
 * The viewer for a file. Quarantined files only get the hex view.
 */
export function viewerFor(file: Pick<ResearchFile, 'kind' | 'mime' | 'quarantined'>): FileViewer {
  if (file.quarantined) {
    return 'hex'
  }

  if (file.kind === 'markdown') {
    return 'markdown'
  }

  if (file.kind === 'text') {
    return 'text'
  }

  if (file.kind === 'image') {
    return SAFE_IMAGES.has(file.mime) ? 'image' : 'hex'
  }

  return file.kind === 'pdf' ? 'pdf' : 'hex'
}

/**
 * The URL of a file's bytes: shown in place (`inline`) or downloaded.
 */
export function contentUrl(id: number, inline = false): string {
  return `${API_BASE}/files/${id}/content` + (inline ? '?inline=true' : '')
}

/**
 * The download URL of one stored revision of a file.
 */
export function revisionUrl(id: number, number: number): string {
  return `${API_BASE}/files/${id}/revisions/${number}/content`
}

/**
 * Rows of a hex view: offset, hex bytes and printable characters, 16 per row.
 */
export function hexRows(bytes: Uint8Array, start = 0): { offset: string; hex: string; ascii: string }[] {
  const rows = []

  for (let at = 0; at < bytes.length; at += 16) {
    const chunk = bytes.subarray(at, at + 16)
    const hex = [...chunk].map((value) => value.toString(16).padStart(2, '0')).join(' ')
    const ascii = [...chunk].map((value) => (value >= 0x20 && value < 0x7f ? String.fromCharCode(value) : '.')).join('')

    rows.push({ offset: (start + at).toString(16).padStart(8, '0'), hex, ascii })
  }

  return rows
}

/**
 * Bytes of a base64 string.
 */
export function fromBase64(data: string): Uint8Array {
  const text = atob(data)
  const bytes = new Uint8Array(text.length)

  for (let index = 0; index < text.length; index++) {
    bytes[index] = text.charCodeAt(index)
  }

  return bytes
}

/**
 * A backend timestamp as a date; one without a zone is UTC.
 */
export function utcDate(value: string): Date {
  return new Date(/[zZ]|[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`)
}
