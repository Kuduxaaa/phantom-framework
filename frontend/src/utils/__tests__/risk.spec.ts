import { describe, expect, it } from 'vitest'
import { scanFindings } from '../scanFindings'
import { compareRisk, riskOf } from '../risk'

const finding = (severity: string, status = 'NEW') => ({ severity, status }) as never

describe('compareRisk', () => {
  it('puts one worse finding before many lesser ones, then counts', () => {
    const sets = [[], Array.from({ length: 9 }, () => finding('MEDIUM')), [finding('HIGH')], [finding('HIGH'), finding('LOW')]]

    expect([...sets].sort(compareRisk)).toEqual([sets[3], sets[2], sets[1], sets[0]])
  })
})

describe('riskOf', () => {
  it('takes its level from the worst open finding', () => {
    expect(riskOf([finding('LOW'), finding('HIGH'), finding('CRITICAL', 'FALSE_POSITIVE')])).toMatchObject({ level: 'HIGH', label: 'High', filled: 5 })
  })

  it('never lets many small ones look like one worse', () => {
    expect(riskOf(Array.from({ length: 500 }, () => finding('MEDIUM'))).filled).toBeLessThan(riskOf([finding('HIGH')]).filled)
    expect(riskOf(Array.from({ length: 500 }, () => finding('HIGH'))).filled).toBeLessThan(riskOf([finding('CRITICAL')]).filled)
  })

  it('is none without open findings', () => {
    expect(riskOf([finding('HIGH', 'RESOLVED')])).toMatchObject({ level: null, filled: 0 })
  })
})

describe('scanFindings', () => {
  it('lists what a scan saw again beside what it recorded', () => {
    const items = [{ id: 1, scan_id: 5 }, { id: 2, scan_id: 4 }, { id: 3, scan_id: 4 }] as never

    expect(scanFindings({ id: 5, summary: { observed: [{ finding_id: 2 }, { finding_id: null }] } }, items).map((item) => item.id)).toEqual([1, 2])
    expect(scanFindings({ id: 4, summary: {} }, items).map((item) => item.id)).toEqual([2, 3])
  })

  it('finds a dismissed finding an older scan kept without its number', () => {
    const items = [{ id: 1, scan_id: 6, title: 'SQL injection', affected_url: 'http://a.test/' }, { id: 2, scan_id: 6, title: 'SQL injection', affected_url: 'http://a.test/b' }] as never

    expect(scanFindings({ id: 5, summary: { observed: [{ finding_id: null, title: 'SQL injection', url: 'http://a.test/' }] } }, items).map((item) => item.id)).toEqual([1])
  })
})
