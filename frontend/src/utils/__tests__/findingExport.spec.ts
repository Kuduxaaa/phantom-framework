import { describe, expect, it } from 'vitest'
import { findingExportUrl } from '../findingExport'

describe('finding export URL', () => {
  it('sends only the filters in use, unassigned as a dash', () => {
    const url = new URL(findingExportUrl(4, { severity: 'high', status: 'all', search: ' xss ' }, 'sarif', false), 'http://x')

    expect(url.pathname.endsWith('/vaults/4/findings/export')).toBe(true)
    expect(Object.fromEntries(url.searchParams)).toEqual({ format: 'sarif', reveal: 'false', severity: 'high', search: 'xss' })
  })

  it('sends nothing for all', () => {
    const url = new URL(findingExportUrl(1, { severity: 'all', status: 'all', search: '' }, 'csv', true), 'http://x')

    expect([...url.searchParams.keys()]).toEqual(['format', 'reveal'])
  })
})
