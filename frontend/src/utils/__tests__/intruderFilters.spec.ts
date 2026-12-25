import { describe, expect, it } from 'vitest'
import { EMPTY_FILTERS, isFiltered, wrongStatuses } from '../intruderQuery'
import { cutsAddress } from '../intruderSteps'

describe('result filters', () => {
  it('names what is not a status code', () => {
    expect(wrongStatuses('200, abc 999')).toEqual(['abc', '999'])
    expect(wrongStatuses('200 0')).toEqual([])
    expect(wrongStatuses('')).toEqual([])
  })

  it('knows when a filter narrows the results', () => {
    expect(isFiltered(EMPTY_FILTERS)).toBe(false)
    expect(isFiltered({ ...EMPTY_FILTERS, status: 'abc' })).toBe(false)
    expect(isFiltered({ ...EMPTY_FILTERS, status: '404' })).toBe(true)
  })
})

describe('cutsAddress', () => {
  const source = { kind: 'list' as const, values: ['plain', "' or 1=1#"] }

  it('points at a typed # until the payloads are encoded', () => {
    expect(cutsAddress({ source, processing: [] })).toBe(true)
    expect(cutsAddress({ source, processing: [{ op: 'url_encode', all: false }] })).toBe(false)
    expect(cutsAddress({ source: { kind: 'list', values: ['plain'] }, processing: [] })).toBe(false)
  })
})
