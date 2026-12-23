/**
 * Reading an access-check matrix for display.
 */

import { describe, expect, it } from 'vitest'
import { alarming, cellOf, groupRows, leaked, servedSignedOut } from '@/utils/access'
import type { AccessCell, AccessCheck, AccessRow } from '@/api/accessTypes'

function cell(verdict: AccessCell['verdict']): AccessCell {
  return { verdict, reason: null, status: null, size: null, similarity: null, duration_ms: null, flow_id: null, error: null, was: null }
}

function row(over: Partial<AccessRow>): AccessRow {
  return {
    id: 1, position: 0, flow_id: 1, baseline_flow_id: null, method: 'GET', scheme: 'https', host: 'app.test', port: 443,
    path: '/x', query: null, pattern: '/x', status_code: 200, size: null, owner: 'p1', facts: {}, cells: {},
    state: 'protected', score: 0, note: null, change: null, finding_id: null, ...over,
  }
}

function check(rows: AccessRow[], trusted: string[] = []): AccessCheck {
  return {
    id: 1, vault_id: 1, previous_id: null, name: 'Check', status: 'completed', actor: 'user', accounts: [],
    options: { unsafe: false, rate: 5, owner: 'p1', trusted }, skipped: {}, counts: {}, total: rows.length, sent: rows.length,
    error: null, created_at: null, finished_at: null, rows,
  }
}

describe('groupRows', () => {
  it('orders the states that need attention first', () => {
    const groups = groupRows([
      row({ id: 1, state: 'public' }),
      row({ id: 2, state: 'exposed' }),
      row({ id: 3, state: 'protected' }),
    ])

    expect(groups.map((group) => group.state)).toEqual(['exposed', 'protected', 'public'])
  })
})

describe('leaked', () => {
  const exposed = row({ owner: 'p1', cells: { p1: cell('owner'), p2: cell('same'), signed_out: cell('refused') } })

  it('flags another account that got the owner data', () => {
    expect(leaked(check([exposed]), exposed, { key: 'p2', profile_id: 2, name: 'Bob', role: null, warning: null })).toBe(true)
  })

  it('does not flag an account allowed to see everything', () => {
    expect(leaked(check([exposed], ['p2']), exposed, { key: 'p2', profile_id: 2, name: 'Bob', role: null, warning: 'got_everything' })).toBe(false)
  })

  it('does not flag the owner itself', () => {
    expect(leaked(check([exposed]), exposed, { key: 'p1', profile_id: 1, name: 'Alice', role: null, warning: null })).toBe(false)
  })
})

describe('servedSignedOut and alarming', () => {
  it('reads the signed-out cell', () => {
    expect(servedSignedOut(row({ cells: { signed_out: cell('same') } }))).toBe(true)
    expect(servedSignedOut(row({ cells: { signed_out: cell('refused') } }))).toBe(false)
  })

  it('treats exposed and open as alarming', () => {
    expect(alarming(row({ state: 'exposed' }))).toBe(true)
    expect(alarming(row({ state: 'open' }))).toBe(true)
    expect(alarming(row({ state: 'public' }))).toBe(false)
  })

  it('falls back to a waiting cell', () => {
    expect(cellOf(row({}), 'p9').verdict).toBe('waiting')
  })
})
