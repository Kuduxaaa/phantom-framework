/**
 * The address a target was added with. A target covers its whole host, so
 * the scheme and port typed are not part of it; they are kept in this
 * browser for the next scan to start from. Only the origin is kept, never
 * credentials, a path or a query.
 */

import { hostOfUrl, startUrl } from './scanForm'

const KEY = 'phantom.typedAddresses'

function read(): Record<string, string> {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(KEY) ?? '{}')

    return stored && typeof stored === 'object' && !Array.isArray(stored) ? (stored as Record<string, string>) : {}
  } catch {
    return {}
  }
}

/**
 * Keep the typed address of a target when it names a scheme or a port;
 * forget an earlier one when it does not.
 */
export function rememberAddress(host: string, typed: string): void {
  const saved = read()
  const text = typed.trim()

  delete saved[host]

  if (hostOfUrl(text) === host && (text.includes('://') || new URL(startUrl(text)).port)) {
    saved[host] = `${new URL(startUrl(text)).origin}/`
  }

  try {
    localStorage.setItem(KEY, JSON.stringify(saved))
  } catch {
    return
  }
}

/**
 * The address a target was added with, or null when it named only a host.
 */
export function typedAddress(host: string): string | null {
  const saved = read()[host]

  return typeof saved === 'string' && hostOfUrl(saved) === host ? saved : null
}
