/**
 * Building blocks for showing and exporting captured exchanges: the raw
 * request/response heads, the request target, and a cURL command.
 * Shared by the proxy detail, the history context menu and the repeater.
 */

import type { FlowDetail, HeaderPair } from '@/api/types'

/**
 * Protocol version as written on the wire, defaulting to HTTP/1.1.
 */
export function wireVersion(version: string | null | undefined): string {
  if (!version) {
    return 'HTTP/1.1'
  }

  return version.toUpperCase().startsWith('HTTP') ? version : `HTTP/${version}`
}

/**
 * Origin-form request target: path plus query string.
 */
export function requestTarget(flow: Pick<FlowDetail, 'path' | 'query'>): string {
  return flow.query ? `${flow.path}?${flow.query}` : flow.path
}

function headerBlock(headers: HeaderPair[]): string {
  return headers.map(([name, value]) => `${name}: ${value}`).join('\n')
}

/**
 * Request line and headers, without the body.
 */
export function requestHead(flow: FlowDetail): string {
  const line = `${flow.method} ${requestTarget(flow)} ${wireVersion(flow.http_version)}`
  const headers = headerBlock(flow.request_headers)

  return headers ? `${line}\n${headers}` : line
}

/**
 * Status line and headers, without the body; empty when there was no
 * response.
 */
export function responseHead(flow: FlowDetail): string {
  if (flow.status_code === null) {
    return ''
  }

  const line = `${wireVersion(flow.http_version)} ${flow.status_code}`
  const headers = headerBlock(flow.response_headers)

  return headers ? `${line}\n${headers}` : line
}

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

/**
 * The request as a cURL command. Binary bodies cannot be pasted into a
 * shell, so they are left out and `binary` says so.
 */
export function curlCommand(flow: FlowDetail): { command: string; binary: boolean } {
  const parts = [`curl -X ${flow.method} ${shellQuote(flow.url)}`]

  for (const [name, value] of flow.request_headers) {
    if (name.toLowerCase() !== 'content-length') {
      parts.push(`-H ${shellQuote(`${name}: ${value}`)}`)
    }
  }

  const body = flow.request_body
  const binary = body?.encoding === 'base64'

  if (body && body.size > 0 && !binary) {
    parts.push(`--data-raw ${shellQuote(body.content)}`)
  }

  return { command: parts.join(' \\\n  '), binary: Boolean(binary) }
}

export interface ParsedRequest {
  method:  string
  target:  string
  version: string
  headers: HeaderPair[]
  body:    string
}

export interface ParsedResponse {
  status:  number
  reason:  string
  version: string
  headers: HeaderPair[]
  body:    string
}

export type ParseResult<T> = { value: T; error: null } | { value: null; error: string | null }

/**
 * Split raw message text into its first line, header pairs and body.
 * Returns an error naming the first line that is not a valid header.
 */
function splitMessage(raw: string): ParseResult<{ first: string; headers: HeaderPair[]; body: string }> {
  const lines = raw.replace(/\r\n/g, '\n').split('\n')
  const start = lines.findIndex((line) => line.trim() !== '')

  if (start === -1) {
    return { value: null, error: null }
  }

  const headers: HeaderPair[] = []

  let index = start + 1

  for (; index < lines.length; index++) {
    const line = lines[index] ?? ''

    if (line.trim() === '') {
      break
    }

    const colon = line.indexOf(':')

    if (colon <= 0) {
      return { value: null, error: `Line ${index + 1} is not a "Name: value" header` }
    }

    headers.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()])
  }

  return { value: { first: (lines[start] ?? '').trim(), headers, body: lines.slice(index + 1).join('\n') }, error: null }
}

/**
 * Parse an edited raw request: "METHOD target HTTP/x", headers, body.
 */
export function parseRawRequest(raw: string): ParseResult<ParsedRequest> {
  const split = splitMessage(raw)

  if (!split.value) {
    return split
  }

  const [method = '', target = '', version = 'HTTP/1.1'] = split.value.first.split(/\s+/)

  if (!method || !target) {
    return { value: null, error: 'The first line must be "METHOD target HTTP/1.1"' }
  }

  return { value: { method: method.toUpperCase(), target, version, headers: split.value.headers, body: split.value.body }, error: null }
}

/**
 * Parse an edited raw response: "HTTP/x status reason", headers, body.
 */
export function parseRawResponse(raw: string): ParseResult<ParsedResponse> {
  const split = splitMessage(raw)

  if (!split.value) {
    return split
  }

  const [version = '', code = '', ...reason] = split.value.first.split(/\s+/)
  const status = Number(code)

  if (!/^HTTP\//i.test(version) || !Number.isInteger(status) || status < 100 || status > 999) {
    return { value: null, error: 'The first line must be "HTTP/1.1 200 OK"' }
  }

  return { value: { status, reason: reason.join(' '), version, headers: split.value.headers, body: split.value.body }, error: null }
}
