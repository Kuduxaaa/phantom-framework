import { describe, expect, it } from 'vitest'
import type { ScanRecord } from '@/types'
import { findingCounts, formatDuration, scanFacts, scanSetup, stagePercent } from '../scanView'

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

const SCAN = {
  url:              'http://lab.localhost/',
  engines:          ['crawler', 'signature'],
  findings_count:   2,
  duration_seconds: 65,
  summary:          { crawler: { pages_crawled: 3, endpoints: 7, parameters: 0, forms: 1 }, signature: { signatures: 26, errors: 1 } },
  config:           { crawl: { depth: 3, max_pages: 100 }, signatures: { ids: [], tags: [], severities: ['high'] }, http: { concurrency: 10 } },
} as unknown as ScanRecord

describe('scanFacts', () => {
  it('says what the scan covered and what could not run', () => {
    expect(scanFacts(SCAN)).toEqual([
      { label: 'Findings', value: '2' },
      { label: 'Pages crawled', value: '3', hint: '7 endpoints, 1 form' },
      { label: 'Signatures run', value: '26', hint: '1 could not run', warn: true },
      { label: 'Took', value: '1m 5s' },
    ])
  })

  it('leaves out an engine that did not run', () => {
    expect(scanFacts({ ...SCAN, summary: {}, duration_seconds: null }).map((fact) => fact.label)).toEqual(['Findings'])
  })
})

describe('scanSetup', () => {
  it('lists only what applies', () => {
    expect(scanSetup(SCAN)).toEqual([
      { label: 'Start', value: 'http://lab.localhost/' },
      { label: 'Runs', value: 'Crawl and signatures' },
      { label: 'Crawl', value: '3 deep, up to 100 pages' },
      { label: 'Signatures', value: 'high' },
      { label: 'Speed', value: '10 at a time' },
    ])
  })
})
