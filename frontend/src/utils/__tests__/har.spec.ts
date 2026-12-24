import { describe, expect, it } from 'vitest'
import type { HarImportResult } from '@/api/harTypes'
import { harExportUrl, harScopeLabel, importCount, looksLikeHar, skipReasons } from '../har'

describe('harExportUrl', () => {
  it('maps filters, drops paging and always states the choice', () => {
    const url = harExportUrl({ query: { host: ['a.test'], method: ['GET', 'POST'], tag: [2], bookmarked: true, limit: 200, before_id: 9 }, ids: [] }, false)
    const params = new URL(url, 'http://x').searchParams

    expect(url.startsWith('/api/v1/flows/export.har?')).toBe(true)
    expect(params.getAll('method')).toEqual(['GET', 'POST'])
    expect(params.get('host')).toBe('a.test')
    expect(params.get('tag')).toBe('2')
    expect(params.get('bookmarked')).toBe('true')
    expect(params.has('limit')).toBe(false)
    expect(params.has('before_id')).toBe(false)
    expect(params.get('reveal')).toBe('false')
  })

  it('exports a selection by ids and ignores the filters', () => {
    const params = new URL(harExportUrl({ query: { host: ['a.test'] }, ids: [5, 7] }, true), 'http://x').searchParams

    expect(params.getAll('ids')).toEqual(['5', '7'])
    expect(params.has('host')).toBe(false)
    expect(params.get('reveal')).toBe('true')
  })

  it('caps ids at the backend limit', () => {
    const ids = Array.from({ length: 1200 }, (_, index) => index + 1)

    expect(new URL(harExportUrl({ query: {}, ids }, false), 'http://x').searchParams.getAll('ids')).toHaveLength(1000)
  })
})

describe('labels and preview', () => {
  const result = {
    valid: 10, in_scope: 4, skip_reasons: { 'request.url is missing': 1, 'bad base64': 3 },
  } as unknown as HarImportResult

  it('describes the export scope', () => {
    expect(harScopeLabel({ query: {}, ids: [1] }, false)).toBe('1 selected request')
    expect(harScopeLabel({ query: { host: ['a'] }, ids: [] }, true)).toBe('Requests matching the filters')
    expect(harScopeLabel({ query: {}, ids: [] }, false)).toBe('The whole history')
  })

  it('orders skip reasons by count and counts what would import', () => {
    expect(skipReasons(result).map((item) => item.reason)).toEqual(['bad base64', 'request.url is missing'])
    expect(importCount(result, false)).toBe(10)
    expect(importCount(result, true)).toBe(4)
  })

  it('recognises HAR files', () => {
    expect(looksLikeHar(new File(['{}'], 'site.har'))).toBe(true)
    expect(looksLikeHar(new File(['x'], 'notes.txt', { type: 'text/plain' }))).toBe(false)
  })
})
