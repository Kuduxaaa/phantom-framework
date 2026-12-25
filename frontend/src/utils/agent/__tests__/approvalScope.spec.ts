import { describe, expect, it } from 'vitest'
import { argumentLine, scopeSummary } from '../approvals'

describe('approval scope summary', () => {
  it('names the workspace and its scope, shortened', () => {
    expect(scopeSummary({ name: 'Acme', scope_enabled: true, scope_rules: { in: ['a.test', 'b.test', 'c.test', 'd.test'], out: ['x.test'] } })).toBe('Acme · in: a.test, b.test, c.test +1 · out: x.test')
    expect(scopeSummary({ name: 'Empty', scope_enabled: true, scope_rules: { in: [], out: [] } })).toBe('Empty · nothing in scope')
    expect(scopeSummary(undefined)).toBeNull()
  })
})

describe('the arguments of a call on one line', () => {
  it('starts with the method and URL whatever order they came in', () => {
    expect(argumentLine('{"headers":[["A","b"]],"url":"http://a.test/x","method":"POST","body":"q=1"}')).toBe('POST http://a.test/x · headers: [1] · body: q=1')
    expect(argumentLine('{"title":"Checklist","tags":[2]}')).toBe('title: Checklist · tags: [1]')
  })
})
