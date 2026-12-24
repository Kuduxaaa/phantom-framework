import { describe, expect, it } from 'vitest'
import type { WsFrame, WsSessionSummary } from '@/api/websocketTypes'
import {
  closeLabel,
  directionLabel,
  framePreview,
  framesExportUrl,
  framesQuery,
  offsetLabel,
  opcodeLabel,
  payloadBody,
  sessionDuration,
} from '../websocket'
import { captureInput, DEFAULT_WS_BYTES, DEFAULT_WS_FRAMES, wsLimitsError } from '../captureLimits'

function frame(change: Partial<WsFrame> = {}): WsFrame {
  return {
    seq:          1,
    direction:    'client',
    opcode:       'text',
    size:         5,
    wire_size:    5,
    truncated:    false,
    masked:       true,
    compressed:   false,
    inflated:     false,
    fragments:    1,
    close_code:   null,
    close_reason: null,
    observed_at:  '2026-11-27T10:00:01.500Z',
    payload:      { encoding: 'utf-8', content: 'hello', kind: 'text', bytes: 5, clipped: false },
    ...change,
  }
}

describe('labels', () => {
  it('names directions, opcodes and close codes', () => {
    expect(directionLabel('client').arrow).toBe('↑')
    expect(directionLabel('server').arrow).toBe('↓')
    expect(opcodeLabel('9')).toBe('ping')
    expect(opcodeLabel('binary')).toBe('binary')
    expect(closeLabel(1000)).toBe('1000 Normal closure')
    expect(closeLabel(4001)).toBe('4001')
    expect(closeLabel(null)).toBe('No close frame')
  })
})

describe('offsetLabel and sessionDuration', () => {
  const opened = '2026-11-27T10:00:00.000Z'

  it('scales with the offset', () => {
    expect(offsetLabel('2026-11-27T10:00:01.500Z', opened)).toBe('+1.500s')
    expect(offsetLabel('2026-11-27T10:00:12.500Z', opened)).toBe('+12.5s')
    expect(offsetLabel('2026-11-27T10:03:04.000Z', opened)).toBe('+3m 04s')
    expect(offsetLabel('2026-11-27T11:02:00.000Z', opened)).toBe('+1h 02m')
    expect(offsetLabel(opened, null)).toBe('')
  })

  it('measures a session until it closed, or until now', () => {
    const summary = { opened_at: opened, closed_at: '2026-11-27T10:00:30.000Z' } as WsSessionSummary

    expect(sessionDuration(summary)).toBe('30.0s')
    expect(sessionDuration({ ...summary, closed_at: null }, new Date('2026-11-27T10:00:05.000Z').getTime())).toBe('5.000s')
  })
})

describe('framePreview', () => {
  it('previews text, binary, close and empty payloads', () => {
    expect(framePreview(frame({ payload: { encoding: 'utf-8', content: '{"a":\n 1}', kind: 'text', bytes: 9, clipped: false } }))).toBe('{"a": 1}')
    expect(framePreview(frame({ opcode: 'binary', size: 2048, payload: { encoding: 'base64', content: 'AAE=', kind: 'binary', bytes: 2048, clipped: true } }))).toBe('Binary · 2 KiB')
    expect(framePreview(frame({ opcode: 'close', close_code: 1000, close_reason: 'bye' }))).toBe('Close · 1000 Normal closure · bye')
    expect(framePreview(frame({ opcode: 'binary', size: 48 }))).toBe('Binary · 48 B')
    expect(framePreview(frame({ truncated: true, payload: { encoding: 'utf-8', content: '', kind: 'text', bytes: 0, clipped: false } }))).toBe('Payload not stored')
  })
})

describe('frames query and export link', () => {
  const filters = { direction: 'server' as const, opcodes: new Set(['ping', 'text'] as const), search: '  token ' }

  it('maps filters to the frames query', () => {
    expect(framesQuery(filters)).toEqual({ direction: ['server'], opcode: ['text', 'ping'], search: 'token' })
    expect(framesQuery({ direction: 'all', opcodes: new Set(), search: '' })).toEqual({})
  })

  it('builds the export link with the choice stated', () => {
    const url = framesExportUrl(41, filters, false)

    expect(url).toContain('/api/v1/flows/41/frames/export.jsonl?')
    expect(url).toContain('direction=server')
    expect(url).toContain('opcode=text&opcode=ping')
    expect(url).toContain('reveal=false')
  })
})

describe('payloadBody', () => {
  it('turns payloads into viewer bodies', () => {
    expect(payloadBody({ encoding: 'utf-8', content: '{"a":1}', kind: 'text', bytes: 7, clipped: false }, false)).toMatchObject({ mime: 'application/json', kind: 'text', truncated: false })
    expect(payloadBody({ encoding: 'base64', content: 'AAE=', kind: 'binary', bytes: 2, clipped: true }, false)).toMatchObject({ encoding: 'base64', kind: 'binary', truncated: true })
    expect(payloadBody({ encoding: 'utf-8', content: 'AB', kind: 'text', bytes: 2, clipped: false }, false, 'binary')).toMatchObject({ encoding: 'base64', content: 'QUI=', kind: 'binary' })
  })
})

describe('WebSocket capture limits', () => {
  it('validates the ranges', () => {
    expect(wsLimitsError(10_000, 0)).toBeNull()
    expect(wsLimitsError(0, 1)).toContain('Messages')
    expect(wsLimitsError(10, -1)).toContain('Stored bytes')
  })

  it('sends defaults as null so they keep following the backend', () => {
    const settings = {
      in_scope_only: false, exclude_static: false, rules: [], max_body_bytes: 524288, memory_budget_bytes: 134217728,
      default_max_body_bytes: 524288, ws_max_frames: DEFAULT_WS_FRAMES, ws_max_bytes: DEFAULT_WS_BYTES,
      static_preset: { extensions: [], mime_types: [], mime_prefixes: [] },
      counters: { skipped: 0, skipped_by_reason: {}, dropped: 0, buffered_bytes: 0, budget_truncations: 0 },
    }

    expect(captureInput(settings)).toMatchObject({ ws_max_frames: null, ws_max_bytes: null })
    expect(captureInput(settings, { ws_max_frames: 50 })).toMatchObject({ ws_max_frames: 50, ws_max_bytes: null })
  })
})
