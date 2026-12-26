import { describe, expect, it } from 'vitest'
import type { ScanRecord } from '@/types'
import { foldFailures, formatDuration, nothingFound, outcomeText, scanIcon, scanSetup, scannedSites, stagePercent } from '../scanView'

describe('foldFailures', () => {
  it('joins only failures of one address that follow each other', () => {
    const scan = (id: number, status: string, url = 'http://a.test/') => ({ id, status, url }) as ScanRecord
    const runs = foldFailures([scan(6, 'FAILED'), scan(5, 'FAILED'), scan(4, 'FAILED', 'http://b.test/'), scan(3, 'COMPLETED'), scan(2, 'COMPLETED'), scan(1, 'FAILED')])

    expect(runs.map((run) => [run.scan.id, run.times])).toEqual([[6, 2], [4, 1], [3, 1], [2, 1], [1, 1]])
  })
})

describe('formatDuration', () => {
  it('scales units', () => {
    expect(formatDuration(4.24)).toBe('4.2s')
    expect(formatDuration(185)).toBe('3m 5s')
    expect(formatDuration(4320)).toBe('1h 12m')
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

describe('scan coverage outcome', () => {
  it('shows insufficient coverage for a finished scan with no discovered endpoints', () => {
    const scan: ScanRecord = { ...SCAN, status: 'COMPLETED', findings_count: 0, summary: {
      crawler: { form_fields_by_method: { POST: 5 }, parameters: 0 },
      coverage: { outcome: 'insufficient_coverage', reasons: ['no_crawler_endpoints'] },
    } }

    expect(outcomeText(scan)).toBe('Insufficient coverage')
    expect(scanIcon(scan)).toBe('dot')
    expect(nothingFound(scan)).toContain('left something out')
  })

  it('shows authentication limits alongside findings', () => {
    const scan: ScanRecord = { ...SCAN, status: 'COMPLETED', summary: { coverage: { outcome: 'authentication_required', reasons: ['redirect_to_password_page'] } } }
    expect(outcomeText(scan)).toBe('Authentication required · 2 findings')
  })
})

describe('scannedSites', () => {
  it('keeps the applications on one host apart', () => {
    const scans = ['http://127.0.0.1:8099/app', 'http://127.0.0.1:8098', 'http://127.0.0.1:8099/', ''].map((url) => ({ url }))

    expect(scannedSites(scans)).toEqual(['http://127.0.0.1:8099', 'http://127.0.0.1:8098'])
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

describe('scanSetup headers', () => {
  it('names the extra headers and never shows their values', () => {
    const scan = { ...SCAN, config: { ...SCAN.config, http: { ...SCAN.config.http, headers: { 'X-QA': 'secret-value' } } } } as typeof SCAN

    expect(scanSetup(scan)).toContainEqual({ label: 'Headers', value: 'X-QA' })
    expect(JSON.stringify(scanSetup(scan))).not.toContain('secret-value')
  })
})
