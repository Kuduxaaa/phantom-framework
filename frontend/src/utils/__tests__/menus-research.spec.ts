import { describe, expect, it } from 'vitest'
import type { ReportSection, ReportSummary } from '@/api/reportTypes'
import type { Finding, ScanRecord } from '@/types'
import { duplicateMenu, enumLabel, findingMenu, linkedRequestMenu } from '../menus/finding'
import { reportMenu, revisionMenu, sectionMenu } from '../menus/report'
import { scanFinished, scanMenu } from '../menus/scan'
import { menuIds } from '../menus/types'

function report(over: Partial<ReportSummary> = {}): ReportSummary {
  return { id: 3, title: 'Q4 pentest', status: 'draft', locked: false, ...over } as ReportSummary
}

function section(over: Partial<ReportSection> = {}): ReportSection {
  return { id: 9, report_id: 3, kind: 'summary', title: 'Summary', included: true, ...over } as ReportSection
}

function finding(over: Partial<Finding> = {}): Finding {
  return { id: 7, title: 'Reflected XSS', status: 'NEW', severity: 'HIGH', affected_url: 'https://a.example/q', target_id: 2, ...over } as Finding
}

function scan(over: Partial<ScanRecord> = {}): ScanRecord {
  return { id: 5, target_id: 2, target_identifier: 'a.example', status: 'COMPLETED', engines: ['nuclei'], ...over } as ScanRecord
}

describe('report menu', () => {
  it('offers the status move that needs no validation', () => {
    expect(menuIds(reportMenu(report()))).toContain('submit')
    expect(menuIds(reportMenu(report({ status: 'in_review' })))).toContain('draft')
    expect(menuIds(reportMenu(report({ status: 'final', locked: true })))).toContain('reopen')
    expect(menuIds(reportMenu(report({ status: 'in_review' })))).not.toContain('final')
  })

  it('exports in every format and cannot rename a locked report', () => {
    const items = reportMenu(report({ status: 'final', locked: true }))

    expect(menuIds(items)).toEqual(expect.arrayContaining(['export:markdown', 'export:html', 'export:pdf']))
    expect(items.find((item) => item.id === 'rename')?.disabled).toBe(true)
    expect(items.at(-1)).toMatchObject({ id: 'delete', danger: true })
  })
})

describe('section menu', () => {
  it('keeps only open and attach when the report is locked', () => {
    expect(menuIds(sectionMenu(section(), { locked: true, first: false, last: false }))).toEqual(['open', 'attach'])
  })

  it('refreshes finding sections and disables moves at the edges', () => {
    const items = sectionMenu(section({ kind: 'finding', included: false }), { locked: false, first: true, last: false })

    expect(menuIds(items)).toEqual(['open', 'attach', 'include', 'refresh', 'up', 'down', 'delete'])
    expect(items.find((item) => item.id === 'up')?.disabled).toBe(true)
    expect(menuIds(sectionMenu(section(), { locked: false, first: false, last: true }))).toContain('exclude')
  })
})

describe('finding menu', () => {
  it('checks the current status and severity', () => {
    const items = findingMenu(finding({ status: 'VALIDATED' }))
    const status = items.find((item) => item.id === 'status')!.children!
    const severity = items.find((item) => item.id === 'severity')!.children!

    expect(status.filter((item) => item.checked).map((item) => item.id)).toEqual(['status:VALIDATED'])
    expect(severity.filter((item) => item.checked).map((item) => item.id)).toEqual(['severity:HIGH'])
  })

  it('copies the URL only when there is one', () => {
    expect(menuIds(findingMenu(finding()))).toContain('url')
    expect(menuIds(findingMenu(finding({ affected_url: '' })))).not.toContain('url')
  })

  it('labels enum values for people', () => {
    expect(enumLabel('FALSE_POSITIVE')).toBe('False positive')
    expect(enumLabel('WONT_FIX')).toBe('Won’t fix')
  })
})

describe('scan menu', () => {
  it('pauses, resumes and cancels live scans and deletes only finished ones', () => {
    expect(menuIds(scanMenu(scan({ status: 'RUNNING' })))).toEqual(['open', 'pause', 'cancel', 'again', 'target', 'link', 'attach'])
    expect(menuIds(scanMenu(scan({ status: 'PAUSED' })))).toEqual(['open', 'resume', 'cancel', 'again', 'target', 'link', 'attach'])
    expect(menuIds(scanMenu(scan({ status: 'QUEUED' })))).not.toContain('pause')
    expect(menuIds(scanMenu(scan()))).toContain('delete')
    expect(menuIds(scanMenu(scan()))).toContain('rerun')
    expect(scanFinished('PAUSED')).toBe(false)
  })

  it('does not offer the target on the target page', () => {
    expect(menuIds(scanMenu(scan(), { inTarget: true }))).not.toContain('target')
  })
})

describe('section revision menu', () => {
  it('offers restore only while the report is not final', () => {
    expect(menuIds(revisionMenu(false))).toEqual(['view', 'copy', 'restore'])
    expect(menuIds(revisionMenu(true))).toEqual(['view', 'copy'])
  })
})

describe('duplicate group menu', () => {
  it('keeps or merges any finding but the kept one', () => {
    expect(menuIds(duplicateMenu(false))).toEqual(['open', 'keep', 'merge'])
    expect(menuIds(duplicateMenu(true))).toEqual(['open'])
  })
})

describe('linked request menu', () => {
  it('opens, previews, captions, copies or unlinks', () => {
    expect(menuIds(linkedRequestMenu())).toEqual(['open', 'preview', 'caption', 'copy', 'unlink'])
  })
})
