/**
 * Pure helpers of the new-scan form.
 */

import type { FlowSummary } from '@/api/types'
import type { Target } from '@/types'
import { splitPort } from './scopePatterns'

const DEFAULT_PORTS: Record<string, number> = { http: 80, https: 443 }

/**
 * The most requests a second a scan can be limited to.
 */
export const MAX_RATE = 1000

const PLAIN_HOST = /^(localhost|\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\])(?=[:/?#]|$)/i

/**
 * The scheme to assume for a host with no port or capture to go on: http
 * for this machine and bare IPs, https for names.
 */
function schemeFor(host: string): 'http' | 'https' {
  return PLAIN_HOST.test(host) ? 'http' : 'https'
}

/**
 * The one port the scope names for a host, or null when it names none or
 * several.
 */
export function scopedPort(host: string, patterns: string[]): number | null {
  const found = patterns.map(splitPort).filter((entry) => entry.port !== null && entry.host.replace(/^\[|\]$/g, '').toLowerCase() === host.toLowerCase())

  return found.length === 1 ? found[0]!.port : null
}

/**
 * Default start URL for a target: where its last captured request went,
 * so the scheme and port are the real ones; else the port its scope
 * names; else http for this machine or a bare IP, https for a name.
 */
export function defaultUrl(t: Target | undefined, seen?: Pick<FlowSummary, 'scheme' | 'host' | 'port'>, port: number | null = null): string {
  if (!t) {
    return ''
  }

  if (!seen) {
    if (port === null) {
      return `${schemeFor(t.identifier)}://${t.identifier}/`
    }

    return port === 443 ? `https://${t.identifier}/` : `${port === 8443 ? 'https' : 'http'}://${t.identifier}${port === 80 ? '' : `:${port}`}/`
  }

  const suffix = seen.port && seen.port !== DEFAULT_PORTS[seen.scheme] ? `:${seen.port}` : ''

  return `${seen.scheme}://${seen.host}${suffix}/`
}

/**
 * Parse "Name: value" lines into a header map.
 */
export function parseHeaders(text: string): Record<string, string> {
  const result: Record<string, string> = {}

  for (const line of text.split('\n')) {
    const index = line.indexOf(':')

    if (index <= 0) {
      continue
    }

    const name = line.slice(0, index).trim()
    const value = line.slice(index + 1).trim()

    if (name) {
      result[name] = value
    }
  }

  return result
}

/**
 * How many non-empty lines of a headers field are not a `Name: value`
 * pair, so the form can tell the user those lines were ignored rather
 * than drop them in silence.
 *
 * @param text The headers field, one header a line.
 * @returns The count of lines that carry no usable name and colon.
 */
export function headerIssues(text: string): number {
  let count = 0

  for (const line of text.split('\n')) {
    if (!line.trim()) {
      continue
    }

    const index = line.indexOf(':')

    if (index <= 0 || !line.slice(0, index).trim()) {
      count += 1
    }
  }

  return count
}

const HEADER_LINE = /^[A-Za-z][\w-]*:(\s|$)/

/**
 * Headers of a copied request that belong to that one request, not to
 * the session.
 */
const NOT_SESSION = /^(host|connection|content-.*|accept.*|transfer-encoding|user-agent|referer|origin|cache-control|pragma|priority|if-.*|sec-.*|upgrade.*|dnt|te)$/i

/**
 * What a pasted session says: a cookie as it is (`sid=…; lang=en`),
 * `Cookie:` or `Authorization:` lines, or a whole copied request, of
 * which only the session is kept.
 */
export function parseSession(text: string): Record<string, string> {
  const lines = text.split('\n').map((line) => line.trim()).filter(Boolean)
  const named = lines.filter((line) => HEADER_LINE.test(line))

  if (named.length) {
    return Object.fromEntries(Object.entries(parseHeaders(named.join('\n'))).filter(([name, value]) => value && !NOT_SESSION.test(name)))
  }

  return lines.length === 1 && /^[^\s=;]+=/.test(lines[0]!) ? { Cookie: lines[0]! } : {}
}

/**
 * The limit a field holds: a whole number from 1 to `max`, null for none
 * when it is empty, undefined when it is neither.
 */
export function limitOf(text: string, max: number): number | null | undefined {
  const value = text.trim()

  if (!value) {
    return null
  }

  return /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= max ? Number(value) : undefined
}

/**
 * Whether form text is no whole number between two limits; empty is fine
 * and means the default.
 */
export function outside(text: string | number, min: number, max: number): boolean {
  const value = String(text).trim()

  return value !== '' && !(/^\d+$/.test(value) && Number(value) >= min && Number(value) <= max)
}

/**
 * An integer from form text, or the fallback.
 */
export function toInt(value: string, fallback: number): number {
  const parsed = Number.parseInt(value, 10)

  return Number.isFinite(parsed) ? parsed : fallback
}

/**
 * The address a scan starts from, as typed or with the scheme filled in:
 * http for this machine and for bare addresses, https for names.
 */
export function startUrl(text: string): string {
  const raw = text.trim()

  if (!raw || /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    return raw
  }

  return `${schemeFor(raw)}://${raw}`
}

/**
 * The host of a typed address, without its port; '' when it is not an
 * http(s) address.
 */
export function hostOfUrl(text: string): string {
  try {
    const parsed = new URL(startUrl(text))

    return /^https?:$/.test(parsed.protocol) && !parsed.hostname.includes('*') && !parsed.hostname.includes('%') ? parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase() : ''
  } catch {
    return ''
  }
}
