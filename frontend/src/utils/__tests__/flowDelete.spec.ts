import { describe, expect, it } from 'vitest'
import { nextAfterDelete, requestCount, withKept, withoutIds } from '../flowDelete'

describe('withKept', () => {
  it('says how many requests stayed as evidence, and nothing when none did', () => {
    expect(withKept('Cleared 3 requests', 0)).toBe('Cleared 3 requests')
    expect(withKept('Cleared 3 requests', 1)).toBe('Cleared 3 requests. Kept 1 request linked to findings')
  })
})

describe('nextAfterDelete', () => {
  const ordered = [50, 40, 30, 20, 10]

  it('keeps the open row when it is not deleted', () => {
    expect(nextAfterDelete(ordered, new Set([20]), 40)).toBe(40)
  })

  it('opens the next kept row in display order', () => {
    expect(nextAfterDelete(ordered, new Set([40]), 40)).toBe(30)
    expect(nextAfterDelete(ordered, new Set([40, 30]), 40)).toBe(20)
  })

  it('falls back to the closest row before it at the end', () => {
    expect(nextAfterDelete(ordered, new Set([10, 20]), 10)).toBe(30)
  })

  it('is null when nothing is open or nothing is left', () => {
    expect(nextAfterDelete(ordered, new Set([40]), null)).toBeNull()
    expect(nextAfterDelete(ordered, new Set(ordered), 30)).toBeNull()
  })

  it('picks the first kept row when the open row is not listed', () => {
    expect(nextAfterDelete(ordered, new Set([99, 50]), 99)).toBe(40)
  })
})

describe('withoutIds', () => {
  it('removes deleted entries and keeps the same array otherwise', () => {
    const list = [{ id: 1 }, { id: 2 }, { id: 3 }]

    expect(withoutIds(list, new Set([2])).map((entry) => entry.id)).toEqual([1, 3])
    expect(withoutIds(list, new Set([9]))).toBe(list)
  })
})

describe('requestCount', () => {
  it('pluralises', () => {
    expect(requestCount(1)).toBe('1 request')
    expect(requestCount(1200)).toBe('1,200 requests')
  })
})
