import { describe, expect, it } from 'vitest'
import { curlCommand, parseRawRequest, parseRawResponse, requestHead, responseHead } from '../httpMessage'
import { prettyJson, tokenizeHead } from '../httpSyntax'
import type { FlowDetail } from '@/api/types'

const flow = {
  id: 1, source: 'proxy', method: 'POST', scheme: 'https', host: 'api.example.com', port: 443,
  path: '/v2/login', query: 'next=/home', status_code: 200, response_size: 2, mime_type: 'application/json',
  duration_ms: 10, in_scope: true, error: null, intercepted: false, edited: false, created_at: null,
  url: 'https://api.example.com/v2/login?next=/home', http_version: '1.1',
  request_headers: [['Host', 'api.example.com'], ['Content-Length', '9'], ['Content-Type', 'application/json']],
  request_body: { encoding: 'utf-8', content: '{"a":"b"}', size: 9, truncated: false },
  response_headers: [['Content-Type', 'application/json']],
  response_body: { encoding: 'utf-8', content: '{}', size: 2, truncated: false },
} as unknown as FlowDetail

describe('heads', () => {
  it('builds the request line with the origin-form target', () => {
    expect(requestHead(flow).split('\n')[0]).toBe('POST /v2/login?next=/home HTTP/1.1')
  })

  it('builds the status line', () => {
    expect(responseHead(flow).split('\n')[0]).toBe('HTTP/1.1 200')
  })
})

describe('curlCommand', () => {
  it('drops Content-Length and keeps the body', () => {
    const { command, binary } = curlCommand(flow)

    expect(binary).toBe(false)
    expect(command).not.toContain('Content-Length')
    expect(command).toContain(`--data-raw '{"a":"b"}'`)
  })
})

describe('raw parsers', () => {
  it('parses an edited request', () => {
    const { value } = parseRawRequest('put /x HTTP/1.1\nHost: a\nX-Test: 1\n\nbody\nline2')

    expect(value).toMatchObject({ method: 'PUT', target: '/x', headers: [['Host', 'a'], ['X-Test', '1']], body: 'body\nline2' })
  })

  it('names the line of a broken header', () => {
    expect(parseRawRequest('GET / HTTP/1.1\nnot a header').error).toBe('Line 2 is not a "Name: value" header')
  })

  it('parses a response with a multi-word reason', () => {
    expect(parseRawResponse('HTTP/1.1 404 Not Found\nA: b\n\n').value).toMatchObject({ status: 404, reason: 'Not Found' })
  })

  it('rejects a bad status line', () => {
    expect(parseRawResponse('HTTP/1.1 abc').error).toBe('The first line must be "HTTP/1.1 200 OK"')
  })
})

describe('syntax', () => {
  it('tokenizes a request line and headers', () => {
    const tokens = tokenizeHead('GET / HTTP/1.1\nHost: a')

    expect(tokens.find((token) => token.cls.includes('tok-method'))?.text).toBe('GET')
    expect(tokens.find((token) => token.cls === 'tok-hname')?.text).toBe('Host')
  })

  it('pretty-prints JSON and rejects non-JSON', () => {
    expect(prettyJson('{"a":1}')).toBe('{\n  "a": 1\n}')
    expect(prettyJson('nope')).toBeNull()
  })
})
