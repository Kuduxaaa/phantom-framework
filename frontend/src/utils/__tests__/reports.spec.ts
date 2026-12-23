import { describe, expect, it } from 'vitest'
import type { ReportIssue, ReportSection, ReportSummary, ReportValidation } from '@/api/reportTypes'
import { brandingProblems, cleanFields, isAccentColor, metaProblems, missingMeta } from '../reports/details'
import { filenameFrom, reportExportUrl, snapshotExportUrl } from '../reports/exportUrl'
import { findingNumbers, findingReview, stepsMarkdown } from '../reports/finding'
import { matchesReport, recentReports } from '../reports/grouping'
import { dropIndex, moveBy, moveTo, sameOrder } from '../reports/sections'
import { issuesBySection, issueTarget, missingFields, refusalErrors, sectionLevel } from '../reports/validation'

function summary(id: number, status: ReportSummary['status'], updated: string, extra: Partial<ReportSummary> = {}): ReportSummary {
  return {
    id, vault_id: 1, title: `Report ${id}`, template: 'bug_bounty', status, audience: 'technical', actor: 'user', locked: status === 'final',
    branding: { org_name: null, accent_color: null, footer: null },
    meta: { client: null, program: null, tester: null, start_date: null, end_date: null, version: '1.0' },
    section_count: 0, finding_count: 0, open_comments: 0, snapshot_count: 0, created_at: updated, updated_at: updated, finalized_at: null,
    ...extra,
  }
}

function issue(level: ReportIssue['level'], code: string, sectionId: number | null, details: Record<string, unknown> = {}): ReportIssue {
  return { level, code, message: code, section_id: sectionId, details }
}

function section(id: number, position: number, kind: ReportSection['kind'], included = true): ReportSection {
  return {
    id, report_id: 1, kind, position, title: `S${id}`, body: '', included, finding_id: kind === 'finding' ? id : null, note_id: null,
    evidence_flow_ids: [], actor: 'user', finding: null, links: [], open_comments: 0, created_at: null, updated_at: null,
  }
}

describe('recentReports', () => {
  const list = [
    summary(1, 'final', '2026-11-01T10:00:00Z'),
    summary(2, 'draft', '2026-11-02T10:00:00Z', { title: 'Acme web', meta: { client: 'Acme', program: null, tester: null, start_date: null, end_date: null, version: '1.0' } }),
    summary(3, 'draft', '2026-11-03T10:00:00Z'),
    summary(4, 'in_review', '2026-11-04T10:00:00Z'),
  ]

  it('lists the newest change first', () => {
    expect(recentReports(list).map((item) => item.id)).toEqual([4, 3, 2, 1])
  })

  it('searches every word over title, template and details', () => {
    expect(recentReports(list, 'acme').map((item) => item.id)).toEqual([2])
    expect(matchesReport(list[1]!, 'bounty acme')).toBe(true)
    expect(matchesReport(list[1]!, 'pentest')).toBe(false)
    expect(recentReports(list, 'nothing-like-this')).toEqual([])
  })
})

describe('validation mapping', () => {
  const validation: ReportValidation = {
    ok:       false,
    errors:   [issue('error', 'empty_section', 5), issue('error', 'missing_metadata', null, { fields: ['program'] })],
    warnings: [issue('warning', 'starter_text', 5), issue('warning', 'secrets', null, { sections: [{ section_id: 7, count: 2 }, { section_id: null, count: 1 }] })],
  }

  it('maps issues to their sections, credentials to every section they were found in', () => {
    const map = issuesBySection(validation)

    expect(map.get(5)!.errors).toHaveLength(1)
    expect(map.get(5)!.warnings).toHaveLength(1)
    expect(map.get(7)!.warnings[0]!.code).toBe('secrets')
    expect(sectionLevel(map.get(5))).toBe('error')
    expect(sectionLevel(map.get(7))).toBe('warning')
    expect(sectionLevel(map.get(99))).toBeNull()
    expect(issuesBySection(null).size).toBe(0)
  })

  it('leads each issue to where it is fixed', () => {
    expect(issueTarget(issue('error', 'empty_section', 5))).toEqual({ type: 'section', id: 5 })
    expect(issueTarget(issue('error', 'missing_metadata', null))).toEqual({ type: 'details' })
    expect(issueTarget(issue('warning', 'open_comments', null))).toEqual({ type: 'comments' })
    expect(issueTarget(issue('error', 'missing_section', null, { kind: 'impact' }))).toEqual({ type: 'add', kind: 'impact' })
    expect(issueTarget(issue('error', 'no_findings', null))).toBeNull()
    expect(missingFields(validation)).toEqual(['program'])
  })

  it('reads the errors of a 409 refusal', () => {
    expect(refusalErrors({ errors: [issue('error', 'x', null)], confirm: 'force=true' })).toHaveLength(1)
    expect(refusalErrors({ policy: 'export' })).toBeNull()
    expect(refusalErrors(null)).toBeNull()
  })
})

describe('section ordering', () => {
  it('moves by one place and clamps at the ends', () => {
    expect(moveBy([1, 2, 3], 2, -1)).toEqual([2, 1, 3])
    expect(moveBy([1, 2, 3], 2, 1)).toEqual([1, 3, 2])
    expect(moveBy([1, 2, 3], 1, -1)).toBeNull()
    expect(moveBy([1, 2, 3], 3, 1)).toBeNull()
    expect(moveBy([1, 2, 3], 9, 1)).toBeNull()
  })

  it('drops before or after a row, keeping every id once', () => {
    expect(moveTo([1, 2, 3, 4], 0, dropIndex(0, 2, true))).toEqual([2, 3, 1, 4])
    expect(moveTo([1, 2, 3, 4], 3, dropIndex(3, 0, false))).toEqual([4, 1, 2, 3])
    expect(dropIndex(1, 1, false)).toBe(1)
    expect(dropIndex(1, 1, true)).toBe(1)
    expect(sameOrder([1, 2], [1, 2])).toBe(true)
    expect(sameOrder([1, 2], [2, 1])).toBe(false)
  })
})

describe('export URLs', () => {
  it('builds report and snapshot downloads with the policy choice', () => {
    expect(reportExportUrl(1, 7, { format: 'markdown', view: 'technical', reveal: false })).toBe('/api/v1/vaults/1/reports/7/export?format=markdown&view=technical&reveal=false')
    expect(reportExportUrl(1, 7, { format: 'html', view: 'executive', reveal: true, force: true })).toBe('/api/v1/vaults/1/reports/7/export?format=html&view=executive&reveal=true&force=true')
    expect(reportExportUrl(1, 7, { format: 'html', view: 'technical' })).toBe('/api/v1/vaults/1/reports/7/export?format=html&view=technical')
    expect(snapshotExportUrl(1, 7, 3, { format: 'markdown', view: 'technical', reveal: false, force: true })).toBe('/api/v1/vaults/1/reports/7/snapshots/3/export?format=markdown&view=technical&reveal=false')
  })

  it('reads the file name from the download answer', () => {
    expect(filenameFrom(`attachment; filename="report.md"; filename*=UTF-8''r%C3%A9port.md`, 'x.md')).toBe('réport.md')
    expect(filenameFrom('attachment; filename="plain.html"', 'x.html')).toBe('plain.html')
    expect(filenameFrom(`attachment; filename*=UTF-8''..%2F..%2Fevil.md`, 'x.md')).toBe('evil.md')
    expect(filenameFrom(null, 'fallback.md')).toBe('fallback.md')
  })
})

describe('details and branding', () => {
  it('accepts only #rrggbb accents', () => {
    expect(isAccentColor('#f0553a')).toBe(true)
    expect(isAccentColor('#F0553A')).toBe(true)
    expect(isAccentColor('#fff')).toBe(false)
    expect(isAccentColor('red')).toBe(false)
    expect(isAccentColor('#f0553a; background:url(x)')).toBe(false)
    expect(brandingProblems({ accent_color: '#12345' }).accent_color).toBeTruthy()
    expect(brandingProblems({ accent_color: '' })).toEqual({})
    expect(brandingProblems({ footer: 'a\nb' }).footer).toBeTruthy()
  })

  it('names missing required details and bad values', () => {
    expect(missingMeta(['program', 'version'], { program: ' ', version: '1.0' })).toEqual(['program'])
    expect(metaProblems({ start_date: '2026-11-10', end_date: '2026-11-01' }).end_date).toBe('Ends before it starts')
    expect(metaProblems({ start_date: '10/11/2026' }).start_date).toBeTruthy()
    expect(metaProblems({ version: 'x'.repeat(33) }).version).toBeTruthy()
    expect(metaProblems({ client: 'Acme\u0007' }).client).toBe('One line only')
    expect(metaProblems({ client: 'Acme', start_date: '2026-11-01', end_date: '2026-11-02', version: '1.0' })).toEqual({})
    expect(cleanFields({ client: '  Acme ', tester: '' })).toEqual({ client: 'Acme', tester: null })
  })
})

describe('finding sections', () => {
  it('numbers included finding sections in report order', () => {
    const numbers = findingNumbers([section(3, 2, 'finding'), section(1, 0, 'summary'), section(2, 1, 'finding', false), section(4, 3, 'finding')])

    expect([...numbers.entries()]).toEqual([[3, 'F-01'], [4, 'F-02']])
  })

  it('renders steps as the report does and names the review state', () => {
    expect(stepsMarkdown('GET /admin HTTP/1.1\nHost: x')).toBe('```http\nGET /admin HTTP/1.1\nHost: x\n```')
    expect(stepsMarkdown('curl -s https://x')).toBe('```sh\ncurl -s https://x\n```')
    expect(stepsMarkdown('POST / HTTP/1.1\n\n```x```')).toBe('````http\nPOST / HTTP/1.1\n\n```x```\n````')
    expect(stepsMarkdown('1. Open the page\n2. Click')).toBe('1. Open the page\n2. Click')
    expect(findingReview('FALSE_POSITIVE')).toBe('rejected')
    expect(findingReview('duplicate')).toBe('rejected')
    expect(findingReview('triaging')).toBe('unvalidated')
    expect(findingReview('validated')).toBe('ok')
  })
})
