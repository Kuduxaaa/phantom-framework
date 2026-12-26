import { describe, expect, it } from 'vitest'
import type { Finding } from '@/types'
import { findingDetail, findingPlace, groupFindings, severityMix, sharedOrigin, shownPlaces } from '../findingGroups'

function finding(id: number, title: string, extra: Partial<Finding> = {}): Finding {
  return { id, title, severity: 'HIGH', cwe_id: 'CWE-639', affected_url: 'https://shop.test:8444/api/orders/1?v=1', ...extra } as Finding
}

const ana = 'Broken access control: the account "Ana" (customer) can read GET /api/orders/1'
const bob = 'Broken access control: the account "Bob" (customer) can read GET /api/orders/2'

describe('groupFindings', () => {
  it('puts one weakness in many places under one name', () => {
    const groups = groupFindings([finding(1, ana), finding(2, 'Reflected XSS', { cwe_id: 'CWE-79' }), finding(3, bob)])

    expect(groups.map((group) => [group.name, group.findings.map((item) => item.id)])).toEqual([['Broken access control', [3, 1]], ['Reflected XSS', [2]]])
  })

  it('names a scanner finding by its weakness and keeps the place out of the detail', () => {
    const sort = finding(1, 'SQL injection: GET /api/products', { cwe_id: 'CWE-89' })
    const search = finding(2, 'SQL injection: POST /api/search', { cwe_id: 'CWE-89' })

    expect(groupFindings([sort, search]).map((group) => [group.name, group.findings.length])).toEqual([['SQL injection', 2]])
    expect(findingDetail(sort)).toBe('')
  })

  it('orders groups by their worst finding and keeps different CWEs apart', () => {
    const groups = groupFindings([finding(1, ana), finding(2, bob, { cwe_id: 'CWE-862', severity: 'CRITICAL' })])

    expect(groups.map((group) => group.cwe)).toEqual(['CWE-862', 'CWE-639'])
  })
})

describe('a long group', () => {
  const group = (count: number) => groupFindings(Array.from({ length: count }, (_, index) => finding(index + 1, bob)))[0]!

  it('shows its first places, and never hides a single one', () => {
    expect([6, 7].map((count) => shownPlaces(group(count), false).length)).toEqual([6, 5])
    expect(shownPlaces(group(7), true)).toHaveLength(7)
  })

  it('names the site only when every place is on it', () => {
    expect(sharedOrigin(group(3))).toBe('https://shop.test:8444')
    expect(sharedOrigin(groupFindings([finding(1, ana), finding(2, bob, { affected_url: 'https://other.test/' })])[0]!)).toBeNull()
  })
})

describe('what a row says', () => {
  it('splits the place from the detail', () => {
    expect(findingPlace(finding(1, ana))).toEqual({ path: '/api/orders/1?v=1', origin: 'https://shop.test:8444' })
    expect(findingPlace({ affected_url: '', target_identifier: 'shop.test' })).toEqual({ path: 'shop.test', origin: '' })
    expect(findingPlace({ affected_url: 'pkg:npm/lodash@4.17.11', target_identifier: 'shop.test' })).toEqual({ path: 'npm/lodash@4.17.11', origin: 'shop.test' })
    expect(findingPlace({ affected_url: 'app/main.py', target_identifier: 'shop.test' })).toEqual({ path: 'app/main.py', origin: 'shop.test' })
    expect(findingDetail(finding(1, ana))).toBe('"Ana" (customer) can read')
    expect(findingDetail(finding(1, 'Reflected XSS'))).toBe('')
  })

  it('counts severities worst first', () => {
    expect(severityMix([finding(1, ana), finding(2, bob, { severity: 'LOW' }), finding(3, ana)])).toEqual([{ severity: 'HIGH', count: 2 }, { severity: 'LOW', count: 1 }])
  })
})
