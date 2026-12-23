import { describe, expect, it } from 'vitest'
import { defaultUrl, parseHeaders, scopedPort, toInt, toggle } from '../scanForm'

describe('scan form helpers', () => {
  it('builds the default start URL', () => {
    expect(defaultUrl({ identifier: 'api.example.com' } as never)).toBe('https://api.example.com/')
    expect(defaultUrl(undefined)).toBe('')
    expect(defaultUrl({ identifier: '127.0.0.1' } as never, undefined, scopedPort('127.0.0.1', ['127.0.0.1:8098']))).toBe('http://127.0.0.1:8098/')
    expect(scopedPort('a.test', ['a.test:1', 'a.test:2', 'a.test'])).toBeNull()
  })

  it('takes the scheme and port of the captured traffic', () => {
    const target = { identifier: '127.0.0.1' } as never

    expect(defaultUrl(target, { scheme: 'http', host: '127.0.0.1', port: 8098 })).toBe('http://127.0.0.1:8098/')
    expect(defaultUrl(target, { scheme: 'http', host: '127.0.0.1', port: 80 })).toBe('http://127.0.0.1/')
  })

  it('toggles list membership', () => {
    expect(toggle(['a', 'b'], 'a')).toEqual(['b'])
    expect(toggle(['a'], 'c')).toEqual(['a', 'c'])
  })

  it('parses header lines and skips malformed ones', () => {
    expect(parseHeaders('Authorization: Bearer x\nbad line\n: empty\nX-A:  1 ')).toEqual({ Authorization: 'Bearer x', 'X-A': '1' })
  })

  it('reads integers with a fallback', () => {
    expect(toInt('12', 3)).toBe(12)
    expect(toInt('abc', 3)).toBe(3)
  })
})
