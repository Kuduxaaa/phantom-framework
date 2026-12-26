import { describe, expect, it } from 'vitest'
import type { ScanRecord } from '@/types'
import { coverageNumbers, coverageSplits, scanGaps } from '../scanCoverage'

const scanOf = (summary: Record<string, unknown>, http: Record<string, unknown> = {}): ScanRecord =>
  ({ status: 'COMPLETED', findings_count: 0, config: { http }, summary }) as unknown as ScanRecord

const reasons = (...names: string[]): Record<string, unknown> => ({ coverage: { outcome: 'insufficient_coverage', reasons: names } })

describe('scanGaps', () => {
  it('has none for a scan that left nothing out', () => {
    expect(scanGaps(scanOf({ coverage: { outcome: 'completed', reasons: [] } }))).toEqual([])
  })

  it('offers a sign-in, or a look at the account the site turned down', () => {
    const summary = { ...reasons('authentication_response'), needs_sign_in: 7 }

    expect(scanGaps(scanOf(summary))[0]).toMatchObject({ title: expect.stringContaining('7'), action: 'signIn' })
    expect(scanGaps(scanOf(summary, { session_profile_id: 3 }))[0]?.action).toBe('accounts')
  })

  it('sends blind checks to the callback address and other skips to the log', () => {
    expect(scanGaps(scanOf({ ...reasons('signature_checks_skipped'), signature: { skipped: 2, skip_reasons: { callback_unconfigured: 2 } } }))[0]?.action).toBe('callbacks')
    expect(scanGaps(scanOf({ ...reasons('signature_checks_skipped'), signature: { skipped: 2, skip_reasons: { no_inputs: 2 } } }))[0]?.action).toBe('activity')
  })

  it('puts the hosts it kept away from last', () => {
    const gaps = scanGaps(scanOf({ ...reasons('no_crawler_endpoints'), blocked_hosts: ['cdn.example', 'ads.example'] }))

    expect(gaps.map((gap) => gap.key)).toEqual(['no_crawler_endpoints', 'refused'])
    expect(gaps[1]?.text).toContain('cdn.example, ads.example')
  })

  it('names a reason it has no words for', () => {
    expect(scanGaps(scanOf(reasons('a_later_reason')))).toEqual([{ key: 'a_later_reason', title: 'a later reason', text: '' }])
  })
})

describe('coverageNumbers', () => {
  it('counts POST fields as inputs without claiming GET coverage', () => {
    const numbers = coverageNumbers(scanOf({ crawler: { parameters: 0, endpoints: 0, forms: 1, input_points: 2, form_fields_by_method: { POST: 2 } } })).map((row) => row.value)

    expect(numbers).toEqual(['1', 'POST (2)', '2', '0', '0'])
  })

  it('leaves out what the scan did not keep', () => {
    expect(coverageNumbers(scanOf({}))).toEqual([])
  })
})

describe('coverageSplits', () => {
  it('adds up the answers of one kind and leaves out the parts that are empty', () => {
    const splits = coverageSplits(scanOf({ request_metrics: { http_statuses: { 200: 5, 204: 1, 404: 2 } }, coverage: { signature_checks: { succeeded: 3, failed: 1, skipped: 0 } } }))

    expect(splits.map((split) => split.parts.map((part) => part.count))).toEqual([[6, 2], [3, 1]])
  })

  it('has none for a scan that kept neither', () => {
    expect(coverageSplits(scanOf({}))).toEqual([])
  })
})
