import { describe, expect, it } from 'vitest'
import { followHost, newRequest, parseTarget, requestTarget } from '../repeaterTarget'

const tab = (raw: string, scheme = 'https', host: string | null = null, port: number | null = null) => ({ raw, scheme, host, port })

describe('repeater target', () => {
  it('follows the request line, then the tab, then the Host header', () => {
    expect(requestTarget(tab('GET http://a.test:81/x HTTP/1.1\n\n', 'https', 'b.test'))).toMatchObject({ text: 'http://a.test:81', fixed: true })
    expect(requestTarget(tab('GET / HTTP/1.1\nHost: c.test\n\n', 'http', 'b.test', 8080)).text).toBe('http://b.test:8080')
    expect(requestTarget(tab('GET / HTTP/1.1\nHost: c.test\n\n')).text).toBe('https://c.test')
    expect(requestTarget(tab('GET / HTTP/1.1\n\nHost: body.test')).authority).toBe('')
  })

  it('reads what was typed', () => {
    expect(parseTarget('127.0.0.1:8098', 'http')).toEqual({ scheme: 'http', host: '127.0.0.1', port: 8098 })
    expect(parseTarget('https://a.test/', 'http')).toEqual({ scheme: 'https', host: 'a.test', port: null })
    expect(parseTarget('[::1]:81', 'http')).toEqual({ scheme: 'http', host: '::1', port: 81 })
    expect(parseTarget('a.test/path', 'http')).toBeNull()
    expect(parseTarget('a.test:99999', 'http')).toBeNull()
  })

  it('moves the Host header only when it named the old address', () => {
    const next = { scheme: 'http' as const, host: '127.0.0.1', port: 81 }

    expect(followHost(tab('GET / HTTP/1.1\r\nHost: a.test\r\n\r\nbody', 'https', 'a.test'), next)).toBe('GET / HTTP/1.1\r\nHost: 127.0.0.1:81\r\n\r\nbody')
    expect(followHost(tab('GET / HTTP/1.1\nHost: other.test\n\n', 'https', 'a.test'), next)).toContain('Host: other.test')
  })

  it('starts a new tab at a useful address', () => {
    expect(newRequest(null, ['*.a.test', '127.0.0.1:8098'])).toMatchObject({ scheme: 'http', host: '127.0.0.1', port: 8098 })
    expect(newRequest(null, ['a.test'])?.raw).toContain('Host: a.test\n')
    expect(newRequest(tab('GET / HTTP/1.1\n\n', 'http', 'b.test', 90), ['a.test'])).toMatchObject({ host: 'b.test', port: 90 })
    expect(newRequest(null, ['*.a.test'])).toBeNull()
  })
})
