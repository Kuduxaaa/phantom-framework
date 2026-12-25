/**
 * The history search language, mirrored from the backend
 * (`app/core/proxy/search_terms.py`) so a live row can be tested against
 * a filtered list: words in the host, path or query, `type:` (content type),
 * `status:` (`404` or `4xx`), `method:`, `host:`, `path:`, `port:`,
 * `body:` (stored body bytes, which only the backend can test),
 * `since:` and `until:` (a date covers the whole day, UTC), `source:`
 * (`browser`, `repeater`, `intruder`, `import`), `label:` (session label,
 * case-insensitive; `label:none` for unlabelled traffic). Quotes keep
 * spaces; an unknown operator stays a word.
 */

import type { ProxyEntry } from '@/types'

export interface SearchTerms {
  text:   string | null
  mime:   string | null
  body:   string | null
  since:  number | null
  until:  number | null
  source: string | null
  label:  string | null
  status: string | null
  method: string | null
  host:   string | null
  path:   string | null
  port:   number | null
}

const SOURCES: Record<string, string> = { browser: 'proxy', proxy: 'proxy', repeater: 'replay', replay: 'replay', intruder: 'intruder', import: 'import', har: 'import', scan: 'scan' }

const TOKEN = /(\w+):"([^"]*)"|(\w+):(\S+)|"([^"]*)"|(\S+)/g

const DAY_MS = 86_400_000

/**
 * A time bound in milliseconds, or null when the value is not a date.
 */
export function bound(value: string, end: boolean): number | null {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    const start = Date.parse(`${value}T00:00:00Z`)

    return Number.isNaN(start) ? null : end ? start + DAY_MS : start
  }

  if (!/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(value)) {
    return null
  }

  const iso = value.replace(' ', 'T')
  const parsed = Date.parse(/[zZ]|[+-]\d{2}:\d{2}$/.test(iso) ? iso : `${iso}Z`)

  return Number.isNaN(parsed) ? null : parsed
}

/**
 * The words and operators of a search.
 */
export function parseSearch(search: string): SearchTerms {
  const words: string[] = []
  const terms: SearchTerms = { text: null, mime: null, body: null, since: null, until: null, source: null, label: null, status: null, method: null, host: null, path: null, port: null }

  for (const match of search.matchAll(TOKEN)) {
    const key = (match[1] ?? match[3] ?? '').toLowerCase()
    const value = (match[1] ? match[2] : match[4]) ?? ''

    if (key === 'type' && value) {
      terms.mime = value.toLowerCase()
    } else if (key === 'body' && value) {
      terms.body = value
    } else if (key === 'source' && SOURCES[value.toLowerCase()]) {
      terms.source = SOURCES[value.toLowerCase()] ?? null
    } else if (key === 'label' && value) {
      terms.label = value.toLowerCase()
    } else if (key === 'status' && /^[1-5](xx|\d\d)?$/i.test(value)) {
      terms.status = value.toLowerCase()
    } else if (key === 'port' && /^\d{1,5}$/.test(value) && Number(value) <= 65535) {
      terms.port = Number(value)
    } else if (key === 'method' && value) {
      terms.method = value.toUpperCase()
    } else if ((key === 'host' || key === 'path') && value) {
      terms[key] = value.toLowerCase()
    } else if ((key === 'since' || key === 'until') && bound(value, key === 'until') !== null) {
      terms[key] = bound(value, key === 'until')
    } else {
      words.push(key ? match[0] : (match[5] ?? match[6] ?? ''))
    }
  }

  terms.text = words.join(' ').trim() || null

  return terms
}

const EXPECTED: Record<string, string> = {
  status: 'a code such as 404, or a class such as 4xx',
  port:   'a number up to 65535',
  since:  'a date such as 2026-01-31',
  until:  'a date such as 2026-01-31',
  source: 'browser, repeater, intruder, scan or import',
}

/**
 * Says which operator of a search holds a value it cannot use (the
 * search then looks for it as a word), or null when there is none.
 */
export function searchProblem(search: string): string | null {
  for (const match of search.matchAll(TOKEN)) {
    const key = (match[1] ?? match[3] ?? '').toLowerCase()

    if (key in EXPECTED && parseSearch(match[0]).text !== null) {
      return `"${match[0]}" was searched as text. ${key}: takes ${EXPECTED[key]}.`
    }
  }

  return null
}

/**
 * Whether a live row passes a search; a `body:` search never does here,
 * since rows carry no body: the row appears once the list reloads.
 */
export function rowMatchesSearch(row: Pick<ProxyEntry, 'host' | 'path' | 'mime' | 'ts' | 'source'> & Partial<Pick<ProxyEntry, 'label' | 'port' | 'status' | 'method'>>, search: string | null | undefined): boolean {
  if (!search?.trim()) {
    return true
  }

  const terms = parseSearch(search)
  const text = terms.text?.toLowerCase()

  if (terms.body) return false
  if (text && !row.path.toLowerCase().includes(text) && !`${row.host}:${row.port}${row.path}`.toLowerCase().includes(text) && !(/^\d+$/.test(text) && [row.port, row.status].includes(Number(text)))) return false
  if (terms.status && !String(row.status ?? '').startsWith(terms.status.replace('xx', ''))) return false
  if (terms.method && row.method !== terms.method) return false
  if (terms.port !== null && row.port !== terms.port) return false
  if (terms.host && !row.host.toLowerCase().includes(terms.host)) return false
  if (terms.path && !row.path.toLowerCase().includes(terms.path)) return false
  if (terms.mime && !(row.mime ?? '').toLowerCase().includes(terms.mime)) return false
  if (terms.source && row.source !== terms.source) return false
  if (terms.label === 'none' && row.label) return false
  if (terms.label && terms.label !== 'none' && (row.label ?? '').toLowerCase() !== terms.label) return false
  if (terms.since !== null && row.ts < terms.since) return false
  if (terms.until !== null && row.ts >= terms.until) return false

  return true
}
