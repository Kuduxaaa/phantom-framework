import { describe, expect, it } from 'vitest'
import { buildEdit, itemRaw } from '@/utils/interceptEdit'
import type { InterceptItemDetail } from '@/api/types'

const request = {
  id: 7, direction: 'request', method: 'POST', url: 'http://example.com/a', scheme: 'http',
  host: 'example.com', port: 80, in_scope: true, status_code: null, body_size: 5, body_editable: true,
  created_at: '', expires_at: '', http_version: 'HTTP/1.1', reason: null,
  headers: [['Host', 'example.com'], ['X-Test', 'original']],
  body: null, raw_body: { encoding: 'utf-8', content: 'hello', size: 5 },
  request_headers: [], request_body: null,
} as unknown as InterceptItemDetail

describe('intercept edits', () => {
  it('renders the held request as raw text', () => {
    expect(itemRaw(request)).toBe('POST http://example.com/a HTTP/1.1\nHost: example.com\nX-Test: original\n\nhello')
  })

  it('sends nothing when the text is untouched', () => {
    expect(buildEdit(request, itemRaw(request))).toEqual({ edit: null, error: null })
  })

  it('sends only the changed headers', () => {
    const raw = itemRaw(request).replace('X-Test: original', 'X-Test: edited')

    expect(buildEdit(request, raw).edit).toEqual({ headers: [['Host', 'example.com'], ['X-Test', 'edited']] })
  })

  it('sends a changed body with its encoding', () => {
    const raw = itemRaw(request).replace(/hello$/, 'bye')

    expect(buildEdit(request, raw).edit).toEqual({ body: 'bye', body_encoding: 'utf-8' })
  })

  it('reports a broken request line', () => {
    expect(buildEdit(request, 'POST\n\n').error).toBe('The first line must be "METHOD target HTTP/1.1"')
  })

  it('never sends a body that is not editable', () => {
    const locked = { ...request, body_editable: false, raw_body: null } as InterceptItemDetail
    const raw = `${itemRaw(locked)}typed`

    expect(buildEdit(locked, raw).edit).toBeNull()
  })
})
