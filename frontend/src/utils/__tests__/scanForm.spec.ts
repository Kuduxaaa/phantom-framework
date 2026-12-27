import { describe, expect, it } from 'vitest'
import { hostOfUrl, startUrl, defaultUrl, headerIssues, parseHeaders, parseSession, scopedPort, toInt } from '../scanForm'

describe('scan form helpers', () => {
  it('reads a session from a cookie, header lines or a copied request', () => {
    expect(parseSession(' sid=a:b; lang=en ')).toEqual({ Cookie: 'sid=a:b; lang=en' })
    expect(parseSession('Authorization: Bearer x')).toEqual({ Authorization: 'Bearer x' })
    expect(parseSession('GET /a?b=1 HTTP/1.1\nHost: shop.test\nAccept: */*\nCookie: sid=1\nX-CSRF-Token: t')).toEqual({ Cookie: 'sid=1', 'X-CSRF-Token': 't' })
    expect(parseSession('just words')).toEqual({})
  })

  it('builds the default start URL', () => {
    expect(defaultUrl({ identifier: 'api.example.com' } as never)).toBe('https://api.example.com/')
    expect(defaultUrl(undefined)).toBe('')
    expect(defaultUrl({ identifier: '127.0.0.1' } as never, undefined, scopedPort('127.0.0.1', ['127.0.0.1:8098']))).toBe('http://127.0.0.1:8098/')
    expect(scopedPort('a.test', ['a.test:1', 'a.test:2', 'a.test'])).toBeNull()
  })

  it('assumes http for this machine and a bare IP when the port is unknown', () => {
    expect(defaultUrl({ identifier: '127.0.0.1' } as never)).toBe('http://127.0.0.1/')
    expect(defaultUrl({ identifier: 'localhost' } as never)).toBe('http://localhost/')
    expect(defaultUrl({ identifier: '10.0.0.5' } as never)).toBe('http://10.0.0.5/')
    expect(defaultUrl({ identifier: 'shop.example.com' } as never)).toBe('https://shop.example.com/')
  })

  it('takes the scheme and port of the captured traffic', () => {
    const target = { identifier: '127.0.0.1' } as never

    expect(defaultUrl(target, { scheme: 'http', host: '127.0.0.1', port: 8098 })).toBe('http://127.0.0.1:8098/')
    expect(defaultUrl(target, { scheme: 'http', host: '127.0.0.1', port: 80 })).toBe('http://127.0.0.1/')
  })

  it('reads what was typed as an address and its host', () => {
    expect(startUrl('shop.example.com/a')).toBe('https://shop.example.com/a')
    expect(startUrl('localhost:3000')).toBe('http://localhost:3000')
    expect(startUrl('10.0.0.5')).toBe('http://10.0.0.5')
    expect(startUrl(' http://a.test ')).toBe('http://a.test')
    expect(hostOfUrl('Shop.Example.com:8443/a')).toBe('shop.example.com')
    expect(hostOfUrl('http://[::1]:8080/')).toBe('::1')

    for (const text of ['', 'not a host', 'ftp://a.test', '*.example.com', 'javascript:alert(1)']) {
      expect(hostOfUrl(text)).toBe('')
    }
  })

  it('parses header lines and skips malformed ones', () => {
    expect(parseHeaders('Authorization: Bearer x\nbad line\n: empty\nX-A:  1 ')).toEqual({ Authorization: 'Bearer x', 'X-A': '1' })
  })

  it('counts header lines that are not a Name: value pair', () => {
    expect(headerIssues('Authorization: Bearer x\nbad line\n: empty\n\n  \nX-A: 1')).toBe(2)
    expect(headerIssues('Authorization: Bearer x\nX-A: 1')).toBe(0)
    expect(headerIssues('')).toBe(0)
  })

  it('reads integers with a fallback', () => {
    expect(toInt('12', 3)).toBe(12)
    expect(toInt('abc', 3)).toBe(3)
  })
})
