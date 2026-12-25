import { describe, expect, it } from 'vitest'
import { comparerBody } from '../comparer'
import { searchProblem } from '../historySearch'

describe('searchProblem', () => {
  it('names the operator with a value it cannot use', () => {
    expect(searchProblem('admin status:abc')).toContain('"status:abc" was searched as text. status:')
    expect(searchProblem('port:99999')).toContain('port:')
  })

  it('has nothing to say about a search that works', () => {
    expect(searchProblem('8199 status:4xx since:2026-01-31 source:repeater foo:bar')).toBeNull()
  })
})

describe('comparerBody', () => {
  it('puts the tags of an HTML body on their own lines, only when formatting', () => {
    const body = { content: '<ul><li>One</li></ul>', encoding: 'utf-8', size: 21 } as Parameters<typeof comparerBody>[0]

    expect(comparerBody(body, true).split('\n').length).toBeGreaterThan(3)
    expect(comparerBody(body, false)).toBe('<ul><li>One</li></ul>')
  })
})
