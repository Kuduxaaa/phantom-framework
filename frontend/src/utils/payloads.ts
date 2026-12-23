/**
 * Pure helpers for the payload library: separators and their escapes,
 * export links, list selection and the masked-text guard.
 *
 * Separator rules mirror `backend/app/core/payloads/separators.py`; the
 * backend remains the authority and reports anything these miss.
 */

import { API_BASE } from '@/api/http'
import { formatBytes } from '@/i18n/format'
import type { PayloadCollection, PayloadFormat, PayloadSeparator, PayloadSelection } from '@/api/payloadTypes'

/**
 * Built-in list categories in the order they are offered, each with a
 * human label; a category not listed here falls under "Other".
 */
export const BUILTIN_GROUPS: { category: string; label: string }[] = [
  { category: 'idor',          label: 'Object IDs' },
  { category: 'lfi',           label: 'Path traversal' },
  { category: 'sqli',          label: 'SQL injection' },
  { category: 'nosql',         label: 'NoSQL injection' },
  { category: 'xss',           label: 'Cross-site scripting' },
  { category: 'ssrf',          label: 'SSRF' },
  { category: 'open-redirect', label: 'Open redirect' },
  { category: 'rce',           label: 'Command injection' },
  { category: 'ssti',          label: 'Template injection' },
  { category: 'headers',       label: 'Headers' },
  { category: 'params',        label: 'Parameters' },
  { category: 'discovery',     label: 'Discovery' },
  { category: 'auth',          label: 'Auth' },
  { category: 'usernames',     label: 'Usernames' },
  { category: 'passwords',     label: 'Passwords' },
  { category: 'fuzzing',       label: 'Fuzzing' },
]

/**
 * Group built-in lists by purpose for the payload-list picker, keeping
 * the group order of `BUILTIN_GROUPS` and dropping empty groups.
 */
export function groupBuiltins(collections: PayloadCollection[]): { label: string; items: PayloadCollection[] }[] {
  const builtins = collections.filter((item) => item.builtin)
  const groups = [...BUILTIN_GROUPS, { category: '', label: 'Other' }]

  return groups
    .map(({ category, label }) => ({
      label,
      items: builtins.filter((item) => (BUILTIN_GROUPS.some((group) => group.category === item.category) ? item.category === category : category === '')),
    }))
    .filter((group) => group.items.length > 0)
}

const ID_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const ID_HEX = /^[0-9a-f]+$/i
const ID_TOKEN = /^[0-9A-Za-z_-]+$/

/**
 * Whether a value reads as an object identifier (a number, UUID, long
 * hex / Mongo id or long mixed token), mirroring the backend.
 */
export function looksLikeId(value: string): boolean {
  if (!value) {
    return false
  }

  if (/^\d+$/.test(value) || ID_UUID.test(value)) {
    return true
  }

  if (ID_HEX.test(value) && value.length >= 16) {
    return true
  }

  return value.length >= 16 && ID_TOKEN.test(value) && /\d/.test(value) && /[A-Za-z]/.test(value)
}

/**
 * The built-in list (by its `source_ref` slug) that best suits a marked
 * position's base value, or null when nothing obvious fits. It is only
 * ever offered as a one-click choice, never filled in on its own.
 */
export function suggestedListRef(base: string): string | null {
  const value = base.trim()

  if (!value) {
    return null
  }

  if (looksLikeId(value)) {
    return 'object-ids'
  }

  if (/^https?:\/\//i.test(value) || value.startsWith('//')) {
    return 'open-redirect'
  }

  if (value.startsWith('/') || value.includes('/')) {
    return 'path-traversal'
  }

  return null
}

export const SEPARATORS: { value: PayloadSeparator; label: string; hint: string }[] = [
  { value: 'newline',   label: 'New line',  hint: '\\n (CRLF accepted)' },
  { value: 'comma',     label: 'Comma',     hint: ',' },
  { value: 'semicolon', label: 'Semicolon', hint: ';' },
  { value: 'tab',       label: 'Tab',       hint: '\\t' },
  { value: 'null',      label: 'Null byte', hint: '\\0' },
  { value: 'custom',    label: 'Custom',    hint: 'escapes \\n \\r \\t \\0 \\\\ \\xHH \\uHHHH' },
]

export const SOURCE_LABELS: Record<string, string> = {
  manual:    'Manual',
  clipboard: 'Clipboard',
  import:    'Import',
  flow:      'Captured',
}

const ESCAPE = /\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[nrt0\\])/g
const MASKED = /•{8} \([^)]+, [\d,]+ chars\)/

/**
 * Decode a custom delimiter written with escapes, or explain why it is
 * invalid.
 */
export function decodeDelimiter(raw: string): { value: string } | { error: string } {
  if (!raw) {
    return { error: 'Enter a delimiter' }
  }

  if (raw.length > 64) {
    return { error: 'At most 64 characters' }
  }

  const stray = raw.replace(ESCAPE, '').indexOf('\\')

  if (stray >= 0) {
    return { error: 'Unknown escape: use \\n \\r \\t \\0 \\\\ \\xHH or \\uHHHH' }
  }

  const value = raw.replace(ESCAPE, (_match, code: string) => {
    if (code.startsWith('x') || code.startsWith('u')) {
      return String.fromCharCode(parseInt(code.slice(1), 16))
    }

    return { n: '\n', r: '\r', t: '\t', '0': '\0', '\\': '\\' }[code] ?? code
  })

  return { value }
}

/**
 * Download link of a collection export, through the vault tree.
 */
export function exportUrl(
  vaultId:      number,
  collectionId: number,
  format:       PayloadFormat,
  separator:    PayloadSeparator = 'newline',
  delimiter:    string | null    = null,
): string {
  const params = new URLSearchParams({ format })

  if (format !== 'json') {
    params.set('separator', separator)
  }

  if (separator === 'custom' && delimiter) {
    params.set('delimiter', delimiter)
  }

  const path = `${API_BASE}/vaults/${vaultId}/payloads/collections/${collectionId}/export`

  return `${path}?${params.toString()}`
}

/**
 * Indices selected by a click: a plain click selects one, Ctrl/Cmd
 * toggles one, Shift extends from the anchor.
 */
export function nextSelection(
  current: Set<number>,
  index:   number,
  anchor:  number | null,
  mode:    'single' | 'toggle' | 'range',
): Set<number> {
  if (mode === 'toggle') {
    const next = new Set(current)

    if (next.has(index)) {
      next.delete(index)
    } else {
      next.add(index)
    }

    return next
  }

  if (mode === 'range' && anchor !== null) {
    const next = new Set(current)

    for (let i = Math.min(anchor, index); i <= Math.max(anchor, index); i += 1) {
      next.add(i)
    }

    return next
  }

  return new Set([index])
}

/**
 * Compress selected indices into the backend's zero-based, end-exclusive
 * ranges; `all` when every item is selected.
 */
export function toSelection(indices: Iterable<number>, total: number): PayloadSelection {
  const sorted = [...new Set(indices)].sort((a, b) => a - b)

  if (total > 0 && sorted.length === total) {
    return { all: true }
  }

  const ranges: { start: number; end: number }[] = []

  for (const index of sorted) {
    const last = ranges[ranges.length - 1]

    if (last && last.end === index) {
      last.end = index + 1
    } else {
      ranges.push({ start: index, end: index + 1 })
    }
  }

  return { ranges }
}

/**
 * Whether text still contains a masked-secret placeholder, which must
 * never be stored as a payload.
 */
export function hasMaskedSecret(text: string): boolean {
  return MASKED.test(text)
}

/**
 * Human-readable byte size.
 */
export function formatSize(bytes: number): string {
  return formatBytes(bytes)
}

/**
 * A file's bytes as base64, for imports whose encoding the backend
 * detects.
 */
export async function fileToBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer())

  let binary = ''

  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }

  return btoa(binary)
}

/**
 * The CSV column to import: blank means the first column, digits are a
 * one-based column number typed by the user (sent zero-based), anything
 * else is a header name, which needs the header row.
 */
export function csvColumnValue(input: string, header: boolean): number | string | null {
  const value = input.trim()

  if (!value) {
    return null
  }

  if (/^\d+$/.test(value)) {
    return Math.max(0, Number(value) - 1)
  }

  return header ? value : null
}

/**
 * Encodings offered for file imports; `auto` lets the backend detect it.
 */
export const ENCODINGS: { value: string; label: string }[] = [
  { value: 'auto',         label: 'Detect' },
  { value: 'utf-8',        label: 'UTF-8' },
  { value: 'utf-16',       label: 'UTF-16' },
  { value: 'latin-1',      label: 'Latin-1' },
  { value: 'windows-1252', label: 'Windows-1252' },
]
