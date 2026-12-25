/**
 * Scope pattern rules, mirroring `backend/app/core/scope_patterns.py` so
 * the scope editor can explain a mistake before saving. The backend stays
 * the authority and validates again.
 *
 * Accepted: an exact host, a `*.` suffix (subdomains only, not the apex),
 * an IP literal, or a CIDR range; all but a range may name a port. A
 * pasted URL is reduced to its host, and its port when it has one.
 */

const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/
const IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const IPV6 = /^[0-9a-f:.]+$/

export type ScopeCheck = { pattern: string } | { error: string }

function isIp(value: string): boolean {
  return IPV4.test(value) || (value.includes(':') && IPV6.test(value) && value.split('::').length <= 2)
}

/**
 * A DNS name; one ending in a number is not, clients read it as an IPv4
 * address.
 */
function validName(name: string): boolean {
  return name.length > 0 && name.length <= 253 && !/(^|\.)\d+$/.test(name) && name.split('.').every((label) => LABEL.test(label))
}

function cidr(value: string): string | null {
  const [address = '', bits = '', extra] = value.split('/')

  if (extra !== undefined || !/^\d{1,3}$/.test(bits) || !isIp(address)) {
    return null
  }

  const max = address.includes(':') ? 128 : 32

  return Number(bits) <= max ? `${address}/${Number(bits)}` : null
}

/**
 * A host and the port after it; an IPv6 literal needs brackets first.
 */
export function splitPort(value: string): { host: string; port: number | null } {
  const match = /^(\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(value)
  const port = match ? Number(match[2]) : 0

  return match && port > 0 && port < 65536 ? { host: match[1]!, port } : { host: value, port: null }
}

function joinPort(host: string, port: number | null): string {
  if (port === null) {
    return host
  }

  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`
}

/**
 * Canonical form of a scope pattern, or the reason it is refused.
 */
export function checkScopePattern(input: string): ScopeCheck {
  let raw = input.trim().toLowerCase()

  if (!raw) {
    return { error: 'Enter a host, *.domain, IP or CIDR range' }
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//.test(raw)) {
    try {
      raw = new URL(raw).host
    } catch {
      return { error: 'Not a valid URL' }
    }
  }

  if (raw.includes('/')) {
    const range = cidr(raw)

    return range ? { pattern: range } : { error: 'Not a valid CIDR range, e.g. 10.0.0.0/24' }
  }

  const { host: bare, port } = splitPort(raw)

  raw = bare

  const wildcard = raw.startsWith('*.')
  const host = (wildcard ? raw.slice(2) : raw).replace(/^\[|\]$/g, '').replace(/\.$/, '')

  if (isIp(host)) {
    return wildcard ? { error: 'A wildcard needs a domain, like *.example.com' } : { pattern: joinPort(host, port) }
  }

  if (host.includes('*')) {
    return { error: 'Only a leading *. is allowed, e.g. *.example.com' }
  }

  if (!validName(host)) {
    return { error: 'Give a host name, *.domain, IP or CIDR range' }
  }

  return { pattern: joinPort(wildcard ? `*.${host}` : host, port) }
}

/**
 * Short description of what a canonical pattern covers.
 */
export function describePattern(pattern: string): string {
  if (pattern.includes('/')) {
    return 'Covers every address in this range'
  }

  const { host, port } = splitPort(pattern)
  const where = port === null ? '' : `, port ${port}`

  if (host.startsWith('*.')) {
    return `Covers every subdomain of ${host.slice(2)}${where}, not ${host.slice(2)} itself`
  }

  return `${isIp(host.replace(/^\[|\]$/g, '')) ? 'Covers this address' : 'Covers this host'}${where} only`
}

/**
 * Whether a range covers an address. An IPv6 range is taken to, so a
 * limit is never claimed that may not hold.
 */
function rangeCovers(range: string, address: string): boolean {
  if (range.includes(':') || !IPV4.test(address)) {
    return range.includes(':') === address.includes(':')
  }

  const [base = '', bits = '32'] = range.split('/')
  const number = (value: string): number => value.split('.').reduce((sum, part) => sum * 256 + Number(part), 0)
  const size = 2 ** (32 - Number(bits))

  return Math.floor(number(base) / size) === Math.floor(number(address) / size)
}

/**
 * The ports of a host these patterns let through: `every` when one names
 * it without a port, else the ports named, none when it is not covered.
 */
export function portsOf(host: string, patterns: string[]): 'every' | number[] {
  const name = host.toLowerCase()
  const ports = new Set<number>()

  for (const pattern of patterns) {
    if (pattern.includes('/')) {
      if (rangeCovers(pattern, name)) {
        return 'every'
      }

      continue
    }

    const entry = splitPort(pattern)
    const listed = entry.host.replace(/^\[|\]$/g, '')

    if (listed === name || (listed.startsWith('*.') && name.endsWith(listed.slice(1)))) {
      if (entry.port === null) {
        return 'every'
      }

      ports.add(entry.port)
    }
  }

  return [...ports].sort((left, right) => left - right)
}
