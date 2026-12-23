import { describe, expect, it } from 'vitest'
import { hostOf } from '../hostInput'

describe('hostOf', () => {
  it.each([
    ['example.com', 'example.com'],
    [' HTTPS://Example.com/login?a=1 ', 'example.com'],
    ['http://127.0.0.1:8098', '127.0.0.1'],
    ['127.0.0.1:8098/x', '127.0.0.1'],
    ['https://user:pass@a.test:8443/#x', 'a.test'],
    ['http://[::1]:80/', '[::1]'],
    ['*.example.com', '*.example.com'],
    ['', ''],
  ])('%s is the host %s', (typed, host) => {
    expect(hostOf(typed)).toBe(host)
  })
})
