import { describe, expect, it } from 'vitest'
import { requestVersion, withVersion } from '../requestVersion'

const RAW = 'GET /a?b=c d HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\nX-A: 1\r\n\r\nConnection: body'

describe('requestVersion', () => {
  it('reads the end of the first line', () => {
    expect(requestVersion(RAW)).toBe('HTTP/1.1')
    expect(requestVersion('\nGET / HTTP/2\n')).toBe('HTTP/2')
    expect(requestVersion('GET /HTTP/2')).toBeNull()
    expect(requestVersion('')).toBeNull()
  })
})

describe('withVersion', () => {
  it('drops per-connection headers for HTTP/2 and leaves the body alone', () => {
    expect(withVersion(RAW, 'HTTP/2')).toBe('GET /a?b=c d HTTP/2\r\nHost: a.test\r\nX-A: 1\r\n\r\nConnection: body')
  })

  it('changes only the version on the way back', () => {
    expect(withVersion('GET / HTTP/2\nConnection: x\n\n', 'HTTP/1.1')).toBe('GET / HTTP/1.1\nConnection: x\n\n')
  })

  it('leaves a line without a version as it is', () => {
    expect(withVersion('GET /', 'HTTP/2')).toBe('GET /')
  })
})
