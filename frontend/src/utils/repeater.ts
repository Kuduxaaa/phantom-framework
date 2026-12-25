/**
 * Pure helpers behind the Repeater: the label and status of a tab, the
 * order of tabs after a drag or a close, a captured flow as raw text, and
 * the replay input a draft resolves to (for handing a tab to Intruder).
 */

import type { FlowDetail, ReplayInput } from '@/api/types'
import type { SendSummary, TabSummary } from '@/api/repeaterTypes'
import { parseRawRequest, wireVersion } from '@/utils/httpMessage'

export interface Parsed {
  input: ReplayInput | null
  error: string | null
}

export interface TabInfo {
  method: string
  path:   string
  host:   string
}

export interface LoadedFlow {
  raw:  string
  note: string | null
}

export const NEW_REQUEST = ['GET https://example.com/ HTTP/1.1', 'User-Agent: Phantom', 'Accept: */*', '', ''].join('\n')

const DEFAULT_PORTS: Record<string, number> = { http: 80, https: 443 }

/**
 * The `host[:port]` a tab sends to when its request line is relative
 * (the port only when it is not the scheme's default), or null.
 */
export function targetHost(tab: Pick<TabSummary, 'scheme' | 'host' | 'port'>): string | null {
  if (!tab.host) {
    return null
  }

  return tab.port && tab.port !== DEFAULT_PORTS[tab.scheme] ? `${tab.host}:${tab.port}` : tab.host
}

/**
 * Parse raw HTTP text into a replay request. A relative target is
 * resolved with `scheme` and the tab's own target (`fallbackHost`), else
 * the Host header, the way the backend resolves it; Content-Length is
 * dropped because the backend recomputes it.
 */
export function parseRepeaterRequest(raw: string, scheme: string, fallbackHost: string | null = null): Parsed {
  const { value, error } = parseRawRequest(raw)

  if (!value) {
    return { input: null, error }
  }

  let url = value.target

  if (!/^https?:\/\//i.test(url)) {
    const host = fallbackHost ?? value.headers.find(([key]) => key.toLowerCase() === 'host')?.[1]

    if (!host) {
      return { input: null, error: 'Use an absolute URL or add a Host header' }
    }

    url = `${scheme}://${host}${url.startsWith('/') ? '' : '/'}${url}`
  }

  return {
    input: {
      method:  value.method,
      url,
      headers: value.headers.filter(([key]) => key.toLowerCase() !== 'content-length'),
      body:    value.body === '' ? null : value.body,
    },
    error: null,
  }
}

export interface LineIssue {
  text:  string
  label: string
  fixed: string
}

const VERSION = String.raw`HTTP\/\d(?:\.\d)?`
const GLUED_HEADER = new RegExp(String.raw`^(.*\s${VERSION})\s*([A-Za-z][\w-]*:.*)$`, 'i')
const GLUED_VERSION = new RegExp(String.raw`^(.*\S)(${VERSION})$`, 'i')
const REQUEST_LINE = new RegExp(String.raw`^(\S+\s+)(.*?)(\s+${VERSION})$`, 'i')

const UNSAFE = /[\s"<>`]/g

/**
 * What looks like a slip in the request line, with the raw text a click
 * would replace it with. Nothing changes on its own: the request is still
 * sent as written, since a broken line can be the test. Null when the
 * line is fine.
 */
export function requestLineIssue(raw: string): LineIssue | null {
  const lines = raw.split('\n')
  const index = lines.findIndex((item) => item.trim())

  if (index < 0) {
    return null
  }

  const line = lines[index]!.trim()
  const issue = (text: string, label: string, ...fixed: string[]): LineIssue => ({
    text,
    label,
    fixed: [...lines.slice(0, index), ...fixed, ...lines.slice(index + 1)].join('\n'),
  })

  const header = GLUED_HEADER.exec(line)

  if (header) {
    return issue(`${header[2]!.split(':')[0]} is on the first line`, 'Split the line', header[1]!, header[2]!)
  }

  const parts = REQUEST_LINE.exec(line)

  if (parts) {
    return /\s/.test(parts[2]!)
      ? issue('Spaces in the path', 'Encode', `${parts[1]}${parts[2]!.replace(UNSAFE, encodeURIComponent)}${parts[3]}`)
      : null
  }

  const version = GLUED_VERSION.exec(line)

  if (version) {
    return issue('No space before HTTP/1.1', 'Add a space', `${version[1]} ${version[2]}`)
  }

  return issue('No HTTP/1.1 at the end', 'Add it', `${line} HTTP/1.1`)
}

/**
 * Method, path and host of a tab, read from its request line and target.
 */
export function tabInfo(tab: Pick<TabSummary, 'request_line' | 'scheme' | 'host' | 'port'>): TabInfo {
  const [method = '', target = ''] = tab.request_line.trim().split(/\s+/)

  if (!method || !target) {
    return { method: '—', path: 'New request', host: '' }
  }

  if (/^https?:\/\//i.test(target)) {
    try {
      const url = new URL(target)

      return { method, path: `${url.pathname}${url.search}` || '/', host: url.host }
    } catch {
      return { method, path: target, host: '' }
    }
  }

  return { method, path: target, host: targetHost(tab) ?? '' }
}

/**
 * Status dot class: `is-err` when the last send failed, `is-<class digit>`
 * after a response, nothing before the first send or after a cancel.
 */
export function tabStatusClass(last: SendSummary | null, error: string | null = null): string {
  if (error || last?.status === 'failed') {
    return 'is-err'
  }

  return last?.status_code ? `is-${String(last.status_code)[0]}` : ''
}

/**
 * Ids after moving the tab `id` to the position of `before` (or to the end
 * when `before` is null).
 */
export function moveTab(ids: number[], id: number, before: number | null): number[] {
  const rest = ids.filter((item) => item !== id)
  const index = before === null ? rest.length : rest.indexOf(before)

  if (index < 0) {
    return ids
  }

  return [...rest.slice(0, index), id, ...rest.slice(index)]
}

/**
 * The tab to show after closing `closed`: the active one if it stays,
 * otherwise its right neighbour, otherwise its left one.
 */
export function nextActive(ids: number[], closed: number, active: number | null): number | null {
  if (active !== closed) {
    return active
  }

  const index = ids.indexOf(closed)
  const rest = ids.filter((item) => item !== closed)

  return rest[Math.min(Math.max(index, 0), rest.length - 1)] ?? null
}

/**
 * The tab the pane shows: the active one while it is still open, otherwise
 * the last open tab, so tabs that arrive from an agent or another window
 * show at once instead of behind the empty state; null when none are open.
 */
export function shownTab(ids: number[], active: number | null): number | null {
  if (active !== null && ids.includes(active)) {
    return active
  }

  return ids.length ? ids[ids.length - 1]! : null
}

/**
 * One-line outcome of a send: status code, failure or cancellation.
 */
export function sendOutcome(send: SendSummary): string {
  if (send.status === 'cancelled') {
    return 'Cancelled'
  }

  if (send.status === 'failed') {
    return send.status_code ? `${send.status_code} · failed` : 'Failed'
  }

  return send.status_code ? String(send.status_code) : 'No status'
}

/**
 * Raw HTTP text of a captured flow, with a note when its body could not
 * be loaded in full.
 */
export function flowToRaw(flow: FlowDetail): LoadedFlow {
  const lines = [`${flow.method} ${flow.url} ${wireVersion(flow.http_version)}`]

  for (const [key, value] of flow.request_headers) {
    lines.push(`${key}: ${value}`)
  }

  const body = flow.request_body

  let note: string | null = null
  let text = ''

  if (body && body.size > 0) {
    if (body.encoding === 'base64') {
      note = 'The captured body is binary and was not loaded.'
    } else {
      text = body.content
      note = body.truncated ? 'The captured body was truncated; only the stored part is loaded.' : null
    }
  }

  return { raw: `${lines.join('\n')}\n\n${text}`, note }
}

/**
 * The path and query of a URL, or the URL itself when it is not one.
 */
export function pathOf(url: string): string {
  try {
    const parsed = new URL(url)

    return `${parsed.pathname}${parsed.search}`
  } catch {
    return url
  }
}

/**
 * The site a response came from when the tab now sends somewhere else, so
 * it is not read as an answer of the new address; null when it is the same.
 */
export function otherSource(url: string, target: string): string | null {
  try {
    const from = new URL(url).origin

    return URL.canParse(target) && new URL(target).origin === from ? null : from
  } catch {
    return null
  }
}

/**
 * What a send changed since the one before it, in words.
 */
export function changeText(send: Pick<SendSummary, 'changes'>): string {
  if (!send.changes) {
    return 'First send'
  }

  return send.changes.length ? `Changed ${send.changes.join(', ')}` : 'Same request again'
}
