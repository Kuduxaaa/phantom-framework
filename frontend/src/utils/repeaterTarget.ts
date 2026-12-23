/**
 * Where a Repeater tab sends its request, and what a new tab starts with.
 * The rules are the backend's (`app/core/repeater/draft.py`): a full URL
 * in the request line, else the tab's own host and port, else the Host
 * header.
 */

import type { TabRead } from '@/api/repeaterTypes'
import { splitPort } from '@/utils/scopePatterns'

export type Scheme = 'https' | 'http'

export interface TargetInput {
  scheme: Scheme
  host:   string
  port:   number | null
}

export interface TargetView {
  scheme:    Scheme
  authority: string
  text:      string
  fixed:     boolean
}

type Tab = Pick<TabRead, 'raw' | 'scheme' | 'host' | 'port'>

const DEFAULT_PORTS: Record<Scheme, number> = { http: 80, https: 443 }
const HOST_LINE = /^(host[ \t]*:[ \t]*)(.*?)([ \t]*\r?)$/im

/**
 * The head of a raw request, before its body.
 */
function headOf(raw: string): string {
  return raw.split(/\r?\n\r?\n/, 1)[0] ?? ''
}

export function authorityOf(target: Pick<TargetInput, 'scheme' | 'host' | 'port'>): string {
  const host = target.host.includes(':') ? `[${target.host}]` : target.host

  return target.port && target.port !== DEFAULT_PORTS[target.scheme] ? `${host}:${target.port}` : host
}

/**
 * The address a tab sends to; `fixed` when its request line names it.
 */
export function requestTarget(tab: Tab): TargetView {
  const scheme: Scheme = tab.scheme === 'http' ? 'http' : 'https'
  const line = tab.raw.trimStart().split(/\s+/, 2)[1] ?? ''
  const absolute = /^(https?):\/\/([^/?#\s]*)/i.exec(line)

  if (absolute) {
    const named = absolute[1]!.toLowerCase() as Scheme

    return { scheme: named, authority: absolute[2]!, text: `${named}://${absolute[2]}`, fixed: true }
  }

  const authority = tab.host ? authorityOf({ scheme, host: tab.host, port: tab.port ?? null }) : HOST_LINE.exec(headOf(tab.raw))?.[2] ?? ''

  return { scheme, authority, text: authority ? `${scheme}://${authority}` : 'No address: set one', fixed: false }
}

/**
 * A typed `host[:port]` or URL as a target, or null when it is not one. A
 * scheme typed in the address wins over the chosen one.
 */
export function parseTarget(value: string, scheme: Scheme): TargetInput | null {
  const text = value.trim()

  if (!text || /[\s/]/.test(text.replace(/^https?:\/\//i, '').replace(/\/$/, ''))) {
    return null
  }

  try {
    const url = new URL(/^https?:\/\//i.test(text) ? text : `${scheme}://${text}`)
    const named: Scheme = url.protocol === 'http:' ? 'http' : 'https'

    return url.hostname ? { scheme: named, host: url.hostname.replace(/^\[|\]$/g, ''), port: url.port ? Number(url.port) : null } : null
  } catch {
    return null
  }
}

/**
 * The raw request after its address changed: the Host header follows when
 * it named the old address, and stays when it was set to something else.
 */
export function followHost(tab: Tab, next: TargetInput): string {
  const before = requestTarget(tab).authority
  const head = headOf(tab.raw)
  const named = HOST_LINE.exec(head)?.[2]

  if (named === undefined || named.toLowerCase() !== before.toLowerCase()) {
    return tab.raw
  }

  return head.replace(HOST_LINE, (_line, name: string, _host, end: string) => `${name}${authorityOf(next)}${end}`) + tab.raw.slice(head.length)
}

/**
 * Whether plain http is the likelier guess for a host nobody has visited:
 * this machine and private networks.
 */
function local(host: string): boolean {
  return /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$)/.test(host) || host.endsWith('.localhost')
}

/**
 * What a new empty tab starts with: the address of the tab in front, else
 * the first host the scope names, else nothing to send to yet.
 */
export function newRequest(active: Tab | null | undefined, scope: string[]): { raw: string } & TargetInput | null {
  const front = active ? parseTarget(requestTarget(active).authority, requestTarget(active).scheme) : null
  const entry = scope.map(splitPort).find((item) => item.host && !/[*/]/.test(item.host))
  const host = entry?.host.replace(/^\[|\]$/g, '') ?? ''
  const plain = local(host) || (entry?.port ?? 443) === 80
  const target = front ?? (entry ? { scheme: plain ? 'http' as const : 'https' as const, host, port: entry.port } : null)

  return target && { ...target, raw: ['GET / HTTP/1.1', `Host: ${authorityOf(target)}`, 'User-Agent: Phantom', 'Accept: */*', '', ''].join('\n') }
}
