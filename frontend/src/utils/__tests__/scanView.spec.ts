import { describe, expect, it } from 'vitest'
import type { ScanRecord } from '@/types'
import { formatDuration, nothingFound, outcomeText, scanCoverageDetails, scanFacts, scanIcon, scanSetup, scannedSites, stagePercent, testedLittle } from '../scanView'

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
      { text: '3 addresses read', hint: '0 recognized inputs, 1 form' },
      { text: '1 signature failed', warn: true },
      { text: '1m 5s', hint: 'How long the scan took' },
    ])
  })

  it('shows the crawler counters', () => {
    const facts = scanFacts({ ...SCAN, summary: { crawler: { pages_crawled: 31, addresses_tried: 36, parameters: 7 } } } as unknown as ScanRecord)

    expect(facts[0]).toEqual({ text: '31 addresses read', hint: '7 recognized inputs, 36 addresses tried' })
  })

  it('does not warn about a skipped signature', () => {
    const facts = scanFacts({ ...SCAN, summary: { signature: { signatures: 27, errors: 0, skipped: 1 } } } as unknown as ScanRecord)

    expect(facts.map((fact) => fact.text)).toEqual(['1m 5s'])
  })

  it('leaves out an engine that did not run', () => {
    expect(scanFacts({ ...SCAN, summary: {}, duration_seconds: null }).map((fact) => fact.text)).toEqual([])
  })
})

describe('scan coverage outcome', () => {
  it('counts POST fields as discovered inputs without claiming GET coverage', () => {
    const scan: ScanRecord = { ...SCAN, status: 'COMPLETED', findings_count: 0, summary: { signature: { signatures: 1 }, crawler: {
      pages_crawled: 1, parameters: 0, endpoints: 0, forms: 1, input_points: 2,
      form_inventory: [{ method: 'POST', path: '/save', inputs: ['note', 'title'] }],
      form_fields_by_method: { POST: 2 },
    } } }
    expect(scanFacts(scan)[0]?.hint).toBe('2 recognized inputs, 1 form')
    expect(scanCoverageDetails(scan)).toEqual(expect.arrayContaining([
      { label: 'Recognized crawler inputs', value: '2' },
      { label: 'Distinct forms saved', value: '1' },
      { label: 'GET inputs', value: '0' },
      { label: 'Crawler endpoint entries', value: '0' },
    ]))
    expect(testedLittle(scan)).toBe(true)
  })

  it('shows insufficient coverage for a finished scan with no discovered endpoints', () => {
    const scan: ScanRecord = { ...SCAN, status: 'COMPLETED', findings_count: 0, summary: {
      crawler: { form_fields_by_method: { POST: 5 }, parameters: 0 },
      coverage: { outcome: 'insufficient_coverage', reasons: ['no_crawler_endpoints'] },
    } }

    expect(outcomeText(scan)).toBe('Insufficient coverage')
    expect(scanIcon(scan)).toBe('dot')
    expect(nothingFound(scan)).toContain('no recognized endpoints')
    expect(scanFacts(scan)[0]).toMatchObject({ text: 'Insufficient coverage', warn: true })
    expect(scanCoverageDetails(scan)).toContainEqual({ label: 'Form fields by method', value: 'POST (5)' })
    expect(scanCoverageDetails(scan)).toContainEqual({ label: 'Recognized crawler inputs', value: '0' })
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

describe('testedLittle', () => {
  const empty = { ...SCAN, status: 'COMPLETED', findings_count: 0, summary: { crawler: { endpoints: 0 }, signature: { signatures: 27 } } } as unknown as ScanRecord

  it('is said only of a finished scan that found no input and no issue', () => {
    expect(testedLittle(empty)).toBe(true)
    expect(testedLittle({ ...empty, status: 'RUNNING' })).toBe(false)
    expect(testedLittle({ ...empty, findings_count: 1 })).toBe(false)
    expect(testedLittle({ ...empty, summary: { ...empty.summary, crawler: { endpoints: 4 } } })).toBe(false)
    expect(testedLittle({ ...empty, summary: { crawler: { endpoints: 0 } } })).toBe(false)
  })
})
