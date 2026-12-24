/**
 * Pure helpers for WebSocket sessions: labels for directions, opcodes
 * and close codes, time offsets from the opening, one-line previews,
 * the frame query of the filters, the export link, and a frame payload
 * as a message body for the shared viewer.
 */

import { API_BASE } from '@/api/http'
import type { MessageBody } from '@/api/proxyTypes'
import type { FrameDirection, FrameOpcode, WsFrame, WsFrameQuery, WsPayload, WsSessionSummary } from '@/api/websocketTypes'
import { formatSize } from '@/utils/captureLimits'

export const OPCODES: FrameOpcode[] = ['text', 'binary', 'close', 'ping', 'pong']

export interface FrameFilters {
  direction: FrameDirection | 'all'
  opcodes:   Set<FrameOpcode>
  search:    string
}

const CLOSE_CODES: Record<number, string> = {
  1000: 'Normal closure',
  1001: 'Going away',
  1002: 'Protocol error',
  1003: 'Unsupported data',
  1005: 'No status',
  1006: 'Abnormal closure',
  1007: 'Invalid payload',
  1008: 'Policy violation',
  1009: 'Message too big',
  1010: 'Missing extension',
  1011: 'Internal error',
  1012: 'Service restart',
  1013: 'Try again later',
  1015: 'TLS handshake',
}

/**
 * Arrow and words for a direction: ↑ sent by the client, ↓ received from
 * the server.
 */
export function directionLabel(direction: FrameDirection): { arrow: string; text: string } {
  return direction === 'client' ? { arrow: '↑', text: 'Client to server' } : { arrow: '↓', text: 'Server to client' }
}

/**
 * Readable opcode name; numeric opcodes from older rows are mapped.
 */
export function opcodeLabel(opcode: string): string {
  const numeric: Record<string, string> = { '1': 'text', '2': 'binary', '8': 'close', '9': 'ping', '10': 'pong' }

  return numeric[opcode] ?? opcode
}

/**
 * Name of a close code: "1000 Normal closure", "4001" for application codes.
 */
export function closeLabel(code: number | null): string {
  if (code === null) {
    return 'No close frame'
  }

  return CLOSE_CODES[code] ? `${code} ${CLOSE_CODES[code]}` : String(code)
}

/**
 * Time since the session opened: "+0.042s", "+12.5s", "+3m 04s", "+1h 02m".
 */
export function offsetLabel(at: string, openedAt: string | null): string {
  if (!openedAt) {
    return ''
  }

  const seconds = Math.max(0, (new Date(at).getTime() - new Date(openedAt).getTime()) / 1000)

  if (seconds < 10) {
    return `+${seconds.toFixed(3)}s`
  }

  if (seconds < 60) {
    return `+${seconds.toFixed(1)}s`
  }

  const minutes = Math.floor(seconds / 60)

  if (minutes < 60) {
    return `+${minutes}m ${String(Math.floor(seconds % 60)).padStart(2, '0')}s`
  }

  return `+${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, '0')}m`
}

/**
 * How long a session lasted, or has lasted so far.
 */
export function sessionDuration(summary: WsSessionSummary | null, now = Date.now()): string {
  if (!summary?.opened_at) {
    return ''
  }

  const end = summary.closed_at ? new Date(summary.closed_at).getTime() : now

  return offsetLabel(new Date(end).toISOString(), summary.opened_at).slice(1)
}

/**
 * One-line preview of a frame for the list.
 */
export function framePreview(frame: WsFrame): string {
  const opcode = opcodeLabel(frame.opcode)

  if (opcode === 'close') {
    return frame.close_code === null ? 'Close' : `Close · ${closeLabel(frame.close_code)}${frame.close_reason ? ` · ${frame.close_reason}` : ''}`
  }

  if (!frame.payload.bytes) {
    return frame.truncated ? 'Payload not stored' : opcode === 'text' ? '(empty)' : opcode
  }

  if (frame.payload.kind === 'binary' || opcode === 'binary') {
    return `Binary · ${formatSize(frame.size)}`
  }

  const line = frame.payload.content.replace(/\s+/g, ' ').trim()

  return line.length > 240 ? `${line.slice(0, 240)}…` : line
}

/**
 * Query parameters of `GET /frames` for the filters (without paging).
 */
export function framesQuery(filters: FrameFilters): WsFrameQuery {
  const query: WsFrameQuery = {}
  const search = filters.search.trim()

  if (filters.direction !== 'all') query.direction = [filters.direction]
  if (filters.opcodes.size) query.opcode = OPCODES.filter((opcode) => filters.opcodes.has(opcode))
  if (search) query.search = search

  return query
}

/**
 * Link of the JSON lines export with the filters; `reveal` always states
 * the user's choice under the export policy.
 */
export function framesExportUrl(flowId: number, filters: FrameFilters, reveal: boolean): string {
  const params = new URLSearchParams()

  for (const [key, value] of Object.entries(framesQuery(filters))) {
    for (const item of Array.isArray(value) ? value : [value]) {
      params.append(key, String(item))
    }
  }

  params.set('reveal', String(reveal))

  const path = `${API_BASE}/flows/${flowId}/frames/export.jsonl`

  return `${path}?${params.toString()}`
}

/**
 * Base64 of a UTF-8 string, for binary messages the backend sent as text
 * because their bytes happened to be valid UTF-8.
 */
function toBase64(text: string): string {
  let binary = ''

  for (const byte of new TextEncoder().encode(text)) {
    binary += String.fromCharCode(byte)
  }

  return btoa(binary)
}

/**
 * A frame payload as a message body for `PMessageView`: text frames as
 * text (JSON is pretty-printed by the viewer), binary frames as bytes for
 * the hex view whatever encoding the backend chose.
 */
export function payloadBody(payload: WsPayload, truncated: boolean, opcode = 'text'): MessageBody {
  const binary = payload.kind === 'binary' || opcodeLabel(opcode) === 'binary'
  const json = !binary && /^\s*[[{]/.test(payload.content)

  return {
    encoding:  binary ? 'base64' : payload.encoding,
    content:   binary && payload.encoding === 'utf-8' ? toBase64(payload.content) : payload.content,
    size:      payload.bytes,
    truncated: truncated || payload.clipped,
    mime:      binary ? 'application/octet-stream' : json ? 'application/json' : 'text/plain',
    kind:      binary ? 'binary' : 'text',
  }
}

/**
 * Frames and bytes per direction for the summary header.
 */
export function directionTotals(summary: WsSessionSummary): { client: string; server: string } {
  return {
    client: `${summary.client_frames.toLocaleString()} · ${formatSize(summary.client_bytes)}`,
    server: `${summary.server_frames.toLocaleString()} · ${formatSize(summary.server_bytes)}`,
  }
}

/**
 * Tooltip of a session row in the history: state, messages and bytes.
 */
export function sessionTooltip(summary: WsSessionSummary | null): string {
  if (!summary) {
    return 'WebSocket session'
  }

  const state = summary.closed_at ? `closed · ${closeLabel(summary.close_code)}` : 'open'
  const totals = directionTotals(summary)

  return `WebSocket session, ${state}\n↑ sent ${totals.client}\n↓ received ${totals.server}`
}
