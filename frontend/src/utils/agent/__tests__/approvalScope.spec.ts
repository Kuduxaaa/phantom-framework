import { describe, expect, it } from 'vitest'
import { scopeSummary } from '../approvals'

describe('approval scope summary', () => {
  it('names the workspace and its scope, shortened', () => {
    expect(scopeSummary({ name: 'Acme', scope_enabled: true, scope_rules: { in: ['a.test', 'b.test', 'c.test', 'd.test'], out: ['x.test'] } })).toBe('Acme · in: a.test, b.test, c.test +1 · out: x.test')
    expect(scopeSummary({ name: 'Empty', scope_enabled: true, scope_rules: { in: [], out: [] } })).toBe('Empty · nothing in scope')
    expect(scopeSummary(undefined)).toBeNull()
  })
})
