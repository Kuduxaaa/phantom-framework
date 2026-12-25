import { describe, expect, it } from 'vitest'
import { flowToRaw, moveTab, NEW_REQUEST, nextActive, otherSource, parseRepeaterRequest, requestLineIssue, sendOutcome, shownTab, tabInfo, tabStatusClass, targetHost } from '../repeater'
import type { FlowDetail } from '@/api/types'
import type { SendSummary } from '@/api/repeaterTypes'

function send(overrides: Partial<SendSummary> = {}): SendSummary {
  return {
    id: 1, tab_id: 1, flow_id: 3, status: 'completed', actor: 'user', method: 'GET', url: 'https://a.test/',
    status_code: 200, response_size: 10, duration_ms: 5, error: null, note: null, sent_at: '2026-11-27T10:00:00Z',
    ...overrides,
  }
}

const flow = {
  method: 'POST', scheme: 'https', url: 'https://api.example.com/login', http_version: '1.1',
  request_headers: [['Host', 'api.example.com'], ['Content-Type', 'application/json']],
  request_body: { encoding: 'utf-8', content: '{"a":"b"}', size: 9, truncated: false },
} as unknown as FlowDetail

describe('parseRepeaterRequest', () => {
  it('keeps an absolute URL and drops Content-Length', () => {
    const { input, error } = parseRepeaterRequest('POST https://a.test/x HTTP/1.1\nContent-Length: 3\nX-A: 1\n\nabc', 'https')

    expect(error).toBeNull()
    expect(input?.url).toBe('https://a.test/x')
    expect(input?.headers).toEqual([['X-A', '1']])
    expect(input?.body).toBe('abc')
  })

  it('resolves a relative target with the scheme and Host header', () => {
    expect(parseRepeaterRequest('GET /p?q=1 HTTP/1.1\nHost: b.test\n\n', 'http').input?.url).toBe('http://b.test/p?q=1')
    expect(parseRepeaterRequest('GET p HTTP/1.1\nHost: b.test\n\n', 'https').input?.url).toBe('https://b.test/p')
  })

  it('rejects a relative target without a Host header', () => {
    expect(parseRepeaterRequest('GET /p HTTP/1.1\n\n', 'https')).toEqual({ input: null, error: 'Use an absolute URL or add a Host header' })
  })

  it('prefers the tab target for a relative line, like the backend', () => {
    expect(parseRepeaterRequest('POST /echo HTTP/1.1\n\n', 'http', '127.0.0.1:9601').input?.url).toBe('http://127.0.0.1:9601/echo')
    expect(targetHost({ scheme: 'http', host: '127.0.0.1', port: 9601 })).toBe('127.0.0.1:9601')
    expect(targetHost({ scheme: 'https', host: 'a.test', port: 443 })).toBe('a.test')
    expect(targetHost({ scheme: 'https', host: null, port: null })).toBeNull()
  })

  it('sends an empty body as null', () => {
    expect(parseRepeaterRequest(NEW_REQUEST, 'https').input?.body).toBeNull()
  })
})

describe('tabInfo', () => {
  it('reads an absolute request line', () => {
    expect(tabInfo({ request_line: 'GET https://example.com/a?b=1 HTTP/1.1', scheme: 'https', host: null, port: null }))
      .toEqual({ method: 'GET', path: '/a?b=1', host: 'example.com' })
  })

  it('uses the tab target for an origin-form line, with a non-default port', () => {
    expect(tabInfo({ request_line: 'POST /login HTTP/1.1', scheme: 'https', host: 'a.test', port: 8443 }))
      .toEqual({ method: 'POST', path: '/login', host: 'a.test:8443' })
    expect(tabInfo({ request_line: 'POST /login HTTP/1.1', scheme: 'https', host: 'a.test', port: 443 }).host).toBe('a.test')
  })

  it('falls back for an empty draft', () => {
    expect(tabInfo({ request_line: '', scheme: 'https', host: null, port: null })).toEqual({ method: '—', path: 'New request', host: '' })
  })
})

describe('tabStatusClass', () => {
  it('reflects failures, cancels and the status class', () => {
    expect(tabStatusClass(null)).toBe('')
    expect(tabStatusClass(null, 'out of scope')).toBe('is-err')
    expect(tabStatusClass(send({ status: 'failed', status_code: null }))).toBe('is-err')
    expect(tabStatusClass(send({ status: 'cancelled', status_code: null }))).toBe('')
    expect(tabStatusClass(send({ status_code: 404 }))).toBe('is-4')
  })
})

describe('moveTab', () => {
  it('moves before another tab or to the end', () => {
    expect(moveTab([1, 2, 3, 4], 4, 2)).toEqual([1, 4, 2, 3])
    expect(moveTab([1, 2, 3, 4], 1, null)).toEqual([2, 3, 4, 1])
    expect(moveTab([1, 2, 3], 2, 9)).toEqual([1, 2, 3])
  })
})

describe('shownTab', () => {
  it('keeps the active tab while it is open', () => {
    expect(shownTab([1, 2, 3], 2)).toBe(2)
  })

  it('shows the last tab when none is active, so new tabs are not left behind the empty state', () => {
    expect(shownTab([1, 2, 3], null)).toBe(3)
  })

  it('falls back to the last tab when the active one is gone', () => {
    expect(shownTab([1, 2], 9)).toBe(2)
  })

  it('shows nothing when there are no tabs', () => {
    expect(shownTab([], 9)).toBeNull()
  })
})

describe('nextActive', () => {
  it('keeps the active tab or picks a neighbour of the closed one', () => {
    expect(nextActive([1, 2, 3], 2, 3)).toBe(3)
    expect(nextActive([1, 2, 3], 2, 2)).toBe(3)
    expect(nextActive([1, 2, 3], 3, 3)).toBe(2)
    expect(nextActive([1], 1, 1)).toBeNull()
  })
})

describe('sendOutcome', () => {
  it('labels the outcome', () => {
    expect(sendOutcome(send())).toBe('200')
    expect(sendOutcome(send({ status: 'cancelled', status_code: null }))).toBe('Cancelled')
    expect(sendOutcome(send({ status: 'failed', status_code: null }))).toBe('Failed')
  })
})

describe('flowToRaw', () => {
  it('writes the request line, headers and body', () => {
    expect(flowToRaw(flow)).toEqual({
      raw:  'POST https://api.example.com/login HTTP/1.1\nHost: api.example.com\nContent-Type: application/json\n\n{"a":"b"}',
      note: null,
    })
  })

  it('leaves out a binary body with a note', () => {
    const binary = { ...flow, request_body: { encoding: 'base64', content: 'AA==', size: 1, truncated: false } } as FlowDetail

    expect(flowToRaw(binary).note).toBe('The captured body is binary and was not loaded.')
    expect(flowToRaw(binary).raw.endsWith('\n\n')).toBe(true)
  })
})

describe('requestLineIssue', () => {
  const rest = '\nUser-Agent: Phantom\n\n'

  it('says nothing about a line that is fine', () => {
    expect(requestLineIssue(`GET /search?q=%3Cb%3E HTTP/1.1${rest}`)).toBeNull()
    expect(requestLineIssue(NEW_REQUEST)).toBeNull()
    expect(requestLineIssue('')).toBeNull()
  })

  it('splits a header that was pulled up into the first line, then encodes the path', () => {
    const split = requestLineIssue(`GET /search?q=<b>' OR '1'='1 HTTP/1.1Host: a.test:8098${rest}`)

    expect(split?.text).toContain('Host is on the first line')
    expect(split?.fixed).toBe(`GET /search?q=<b>' OR '1'='1 HTTP/1.1\nHost: a.test:8098${rest}`)

    const encoded = requestLineIssue(split!.fixed)

    expect(encoded?.fixed).toBe(`GET /search?q=%3Cb%3E'%20OR%20'1'='1 HTTP/1.1\nHost: a.test:8098${rest}`)
    expect(requestLineIssue(encoded!.fixed)).toBeNull()
  })

  it('completes or separates the version', () => {
    expect(requestLineIssue('GET /aHTTP/1.1\nHost: a.test')?.fixed).toBe('GET /a HTTP/1.1\nHost: a.test')
    expect(requestLineIssue('GET /a\nHost: a.test')?.fixed).toBe('GET /a HTTP/1.1\nHost: a.test')
  })
})

describe('otherSource', () => {
  it('names the site of a response the tab no longer sends to', () => {
    expect(otherSource('http://127.0.0.1:8198/login', 'http://127.0.0.1:8199')).toBe('http://127.0.0.1:8198')
    expect(otherSource('http://127.0.0.1:8198/login', 'http://127.0.0.1:8198')).toBeNull()
    expect(otherSource('https://a.test/x', 'https://a.test:443')).toBeNull()
  })
})
