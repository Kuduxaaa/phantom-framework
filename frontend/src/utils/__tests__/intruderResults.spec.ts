import { describe, expect, it } from 'vitest'
import { diffLabel, payloadSummary, resultLabel } from '../intruderResults'
import type { AttackResult } from '@/api/intruderTypes'

const row = (over: Partial<AttackResult>): AttackResult => ({
  index: 0, payloads: [], method: 'GET', url: '/', status_code: 200, length: 0,
  duration_ms: 0, matched: [], error: null, sent: true, attempts: 1, ...over,
})

describe('diffLabel', () => {
  it('signs the difference and blanks equal or unknown values', () => {
    expect(diffLabel(150, 100)).toBe('+50')
    expect(diffLabel(60, 100)).toBe('\u221240')
    expect(diffLabel(100, 100)).toBe('')
    expect(diffLabel(100, null)).toBe('')
    expect(diffLabel(null, 100)).toBe('')
  })
})

describe('resultLabel', () => {
  it('names the baseline as the original request', () => {
    expect(resultLabel(-1)).toBe('the original request')
    expect(resultLabel(7)).toBe('request #7')
  })
})

describe('payloadSummary', () => {
  it('describes the baseline row and lists payloads otherwise', () => {
    expect(payloadSummary(row({ index: -1 }))).toContain('Original request')
    expect(payloadSummary(row({ index: 2, payloads: [{ position: '1', value: 'admin', captured: false }] }))).toBe('§1 admin')
  })
})
