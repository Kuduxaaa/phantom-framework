/**
 * Pure helpers of the new-scan form.
 */

import type { FlowSummary } from '@/api/types'
import type { Target } from '@/types'
import { splitPort } from './scopePatterns'

const DEFAULT_PORTS: Record<string, number> = { http: 80, https: 443 }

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
 * names; else https.
 */
export function defaultUrl(t: Target | undefined, seen?: Pick<FlowSummary, 'scheme' | 'host' | 'port'>, port: number | null = null): string {
  if (!t) {
    return ''
  }

  if (!seen) {
    return port === null || port === 443 ? `https://${t.identifier}/` : `${port === 8443 ? 'https' : 'http'}://${t.identifier}${port === 80 ? '' : `:${port}`}/`
  }

  const suffix = seen.port && seen.port !== DEFAULT_PORTS[seen.scheme] ? `:${seen.port}` : ''

  return `${seen.scheme}://${seen.host}${suffix}/`
}

/**
 * Add or remove a value from a list.
 */
export function toggle<T>(list: T[], value: T): T[] {
  return list.includes(value) ? list.filter((item) => item !== value) : [...list, value]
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
 * An integer from form text, or the fallback.
 */
export function toInt(value: string, fallback: number): number {
  const parsed = Number.parseInt(value, 10)

  return Number.isFinite(parsed) ? parsed : fallback
}
