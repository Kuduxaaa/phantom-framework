import { describe, expect, it } from 'vitest'
import { budgetOf } from '@/utils/engagement'

describe('budgetOf', () => {
  it('reads a whole number, and an empty field as no limit', () => {
    expect(budgetOf(' 5000 ')).toBe(5000)
    expect(budgetOf('')).toBeNull()
  })

  it('never takes a wrong value for no limit', () => {
    for (const text of ['-5', '0', '1.5', '5e3', 'many', '100000001']) {
      expect(budgetOf(text)).toBeUndefined()
    }
  })
})
