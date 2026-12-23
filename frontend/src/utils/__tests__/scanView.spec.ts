import { describe, expect, it } from 'vitest'
import { engineSteps, findingCounts, formatDuration, stagePercent } from '../scanView'

describe('formatDuration', () => {
  it('scales units', () => {
    expect(formatDuration(4.24)).toBe('4.2s')
    expect(formatDuration(185)).toBe('3m 5s')
    expect(formatDuration(4320)).toBe('1h 12m')
  })
})

describe('findingCounts', () => {
  it('counts finding lines by their severity prefix only', () => {
    const counts = findingCounts([
      { ts: 1, level: 'finding', text: '[high] SQL injection' },
      { ts: 2, level: 'finding', text: '[HIGH] Reflected XSS' },
      { ts: 3, level: 'finding', text: '[low] Header missing' },
      { ts: 4, level: 'info', text: '[critical] not a finding line' },
      { ts: 5, level: 'finding', text: 'no prefix' },
    ] as never)

    expect(counts).toEqual({ critical: 0, high: 2, medium: 0, low: 1 })
  })
})

describe('stagePercent', () => {
  it('combines stages and caps at 100', () => {
    expect(stagePercent([])).toBe(0)
    expect(stagePercent([{ name: 'crawl', done: 5, total: 10 }, { name: 'sig', done: 5, total: 10 }])).toBe(50)
    expect(stagePercent([{ name: 'crawl', done: 12, total: 10 }])).toBe(100)
  })
})

describe('engineSteps', () => {
  it('says what each engine did and leaves out zeros', () => {
    expect(engineSteps({ crawler: { pages_crawled: 3, endpoints: 7, parameters: 4, forms: 1 }, signature: { signatures: 26, matched: 0 } })).toEqual([
      { title: 'Crawled 3 pages', detail: '7 places to inject, 4 parameters, 1 form' },
      { title: 'Ran 26 signatures', detail: 'None matched' },
    ])
    expect(engineSteps({ crawler: { pages_crawled: 1 } })).toEqual([{ title: 'Crawled 1 page', detail: '' }])
  })
})
