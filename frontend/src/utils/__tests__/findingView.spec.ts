import { describe, expect, it } from 'vitest'
import type { Finding } from '@/types'
import { findingHeading, findingReferences, findingTimeline, findingTotals, markedParts, matchBody, matchCurl, searchFindings, sortFindings, statusLabel } from '../findingView'

function finding(partial: Partial<Finding>): Finding {
  return {
    id: 1, target_id: 1, target_identifier: 'example.com', scan_id: null, signature_pk: null, signature_id: null,
    title: 'Finding', severity: 'LOW', status: 'NEW', cvss_score: null, cwe_id: null, affected_url: '',
    affected_parameter: null, description: '', poc: '', remediation: '', evidence: null,
    created_at: new Date('2026-11-27T10:00:00Z'), updated_at: null, ...partial,
  }
}

describe('findingHeading', () => {
  it('drops the request a title ends with only when the address is shown', () => {
    const title = 'SQL injection: GET /items?id=1'

    expect(findingHeading({ title, affected_url: 'http://lab.localhost/items?id=1' })).toBe('SQL injection')
    expect(findingHeading({ title, affected_url: '' })).toBe(title)
    expect(findingHeading({ title: 'Missing header: CSP', affected_url: 'http://lab.localhost/' })).toBe('Missing header: CSP')
  })
})

describe('markedParts', () => {
  it('cuts the answer at every place the payload came back', () => {
    expect(markedParts('a<x>b<x>', '<x>')).toEqual([{ text: 'a', marked: false }, { text: '<x>', marked: true }, { text: 'b', marked: false }, { text: '<x>', marked: true }])
    expect(markedParts("near '''", "'")).toEqual([{ text: 'near ', marked: false }, { text: "'''", marked: true }])
    expect(markedParts('plain', '')).toEqual([{ text: 'plain', marked: false }])
  })
})

describe('sortFindings', () => {
  it('puts the most severe first, then the newest', () => {
    const sorted = sortFindings([
      finding({ id: 1, severity: 'LOW' }),
      finding({ id: 2, severity: 'CRITICAL' }),
      finding({ id: 3, severity: 'LOW' }),
    ])

    expect(sorted.map((item) => item.id)).toEqual([2, 3, 1])
  })
})

describe('searchFindings', () => {
  it('matches title, URL, CWE and signature, case-insensitively', () => {
    const items = [
      finding({ id: 1, title: 'Reflected XSS' }),
      finding({ id: 2, affected_url: 'https://api.example.com/login' }),
      finding({ id: 3, cwe_id: 'CWE-89' }),
    ]

    expect(searchFindings(items, 'xss').map((item) => item.id)).toEqual([1])
    expect(searchFindings(items, 'LOGIN').map((item) => item.id)).toEqual([2])
    expect(searchFindings(items, 'cwe-89').map((item) => item.id)).toEqual([3])
    expect(searchFindings(items, '  ')).toHaveLength(3)
  })
})

describe('findingTotals', () => {
  it('counts open, validated and reported findings', () => {
    expect(findingTotals([
      finding({ status: 'NEW' }),
      finding({ status: 'TRIAGING' }),
      finding({ status: 'VALIDATED' }),
      finding({ status: 'ACCEPTED' }),
    ])).toEqual({ open: 3, validated: 1, reported: 1 })
  })
})

describe('references and timeline', () => {
  it('links CWE and CVE identifiers', () => {
    expect(findingReferences({ cwe_id: 'CWE-79', cve_id: 'CVE-2024-1' }).map((ref) => ref.href)).toEqual([
      'https://cwe.mitre.org/data/definitions/79.html',
      'https://nvd.nist.gov/vuln/detail/CVE-2024-1',
    ])
  })

  it('lists events newest first', () => {
    const events = findingTimeline(finding({
      scan_id:     4,
      status:      'REPORTED',
      updated_at:  new Date('2026-11-27T11:00:00Z'),
      reported_at: new Date('2026-11-27T12:00:00Z'),
    }))

    expect(events.map((event) => event.text)).toEqual(['Marked as reported', 'Last updated · Reported', 'Finding recorded'])
    expect(events[2]!.who).toBe('scan #4')
    expect(statusLabel('FALSE_POSITIVE')).toBe('False positive')
  })
})

describe('matchBody', () => {
  it('summarises the request and payloads', () => {
    expect(matchBody({ url: 'https://a.test/?q=1', method: 'POST', status_code: 500, payload: "'", payloads: { q: "'" }, extracted: null }))
      .toBe("POST https://a.test/?q=1\nHTTP 500\n\npayload: '\nq: '")
  })
})

describe('finding change events', () => {
  it('describes status, severity and rationale changes for the timeline', async () => {
    const { changeEvent } = await import('../findingView')
    const base = { id: 1, finding_id: 1, actor: 'agent', created_at: '2026-12-01T10:00:00Z' }

    expect(changeEvent({ ...base, field: 'status', before: 'false_positive', after: 'reopened' })).toEqual({ at: new Date('2026-12-01T10:00:00Z'), who: 'agent', text: 'Status: false positive → reopened' })
    expect(changeEvent({ ...base, field: 'rationale', before: null, after: 'Because' }).text).toBe('Severity rationale written')
    expect(changeEvent({ ...base, field: 'cvss', before: null, after: '9.8 CVSS:3.1/…' }).text).toBe('CVSS: — → 9.8 CVSS:3.1/…')
  })
})

describe('finding source', () => {
  it('says how a finding arrived', async () => {
    const { sourceLabel } = await import('../findingView')

    expect(sourceLabel({ source: 'scan', scan_id: 4 })).toBe('Found by a scan (#4)')
    expect(sourceLabel({ source: 'import', scan_id: null })).toBe('Imported')
    expect(sourceLabel({ source: 'agent', scan_id: null })).toBe('Recorded by an agent')
  })
})

describe('recorded scope', () => {
  it('says how the URL stood when the finding was recorded', async () => {
    const { recordedScope } = await import('../findingView')

    expect(recordedScope({ scope_version: 3, scope_in: false })).toBe('When recorded: out of scope (scope as it was then)')
    expect(recordedScope({ scope_version: null, scope_in: null })).toBeNull()
  })
})

describe('matchCurl', () => {
  it('repeats the headers the signature sent', () => {
    const match = { url: 'http://app.test/api/user', method: 'GET', status_code: 401, payload: null, payloads: null, extracted: null, headers: { Origin: 'https://evil.example' } }

    expect(matchCurl(match)).toBe("curl -H 'Origin: https://evil.example' 'http://app.test/api/user'")
    expect(matchCurl({ ...match, headers: null })).toBe("curl 'http://app.test/api/user'")
    expect(matchCurl({ ...match, method: 'POST' })).toBeNull()
  })
})
