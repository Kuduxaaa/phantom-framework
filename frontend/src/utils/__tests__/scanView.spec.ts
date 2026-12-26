import { describe, expect, it } from 'vitest'
import type { ScanRecord } from '@/types'
import { formatDuration, scanFacts, scanSetup, scannedSites, stagePercent } from '../scanView'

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

describe('scanFacts', () => {
  it('says what the scan covered and what could not run', () => {
    expect(scanFacts(SCAN)).toEqual([
      { text: '3 pages', hint: '1 form' },
      { text: '1 signature failed', warn: true },
      { text: '1m 5s', hint: 'How long the scan took' },
    ])
  })

  it('counts pages and parameters like the Site tab, not addresses', () => {
    const page = (url: string, params: string[]) => ({ url, params, status: 200, mime: 'text/html', hits: 1, stage: 'crawler' })
    const site = [page('http://a.test/', ['sort']), page('http://a.test/product', ['id']), page('http://a.test/%0a', [])]
    const facts = scanFacts({ ...SCAN, summary: { crawler: { pages_crawled: 31, addresses_tried: 36, parameters: 7 } } } as unknown as ScanRecord, site)

    expect(facts[0]).toEqual({ text: '2 pages', hint: '2 parameters, 36 addresses tried' })
  })

  it('does not warn about a skipped signature', () => {
    const facts = scanFacts({ ...SCAN, summary: { signature: { signatures: 27, errors: 0, skipped: 1 } } } as unknown as ScanRecord)

    expect(facts.map((fact) => fact.text)).toEqual(['1m 5s'])
  })

  it('leaves out an engine that did not run', () => {
    expect(scanFacts({ ...SCAN, summary: {}, duration_seconds: null }).map((fact) => fact.text)).toEqual([])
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
