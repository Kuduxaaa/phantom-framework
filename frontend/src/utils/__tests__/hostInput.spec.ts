import { describe, expect, it } from 'vitest'
import { hostOf, portOf } from '../hostInput'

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

describe('portOf', () => {
  it.each([
    ['http://127.0.0.1:8098/login', 8098],
    ['user:pass@a.test:8443', 8443],
    ['https://user:1234@a.test/', null],
    ['[::1]:80', 80],
    ['::1', null],
    ['example.com', null],
  ])('%s names the port %s', (typed, port) => {
    expect(portOf(typed)).toBe(port)
  })
})
