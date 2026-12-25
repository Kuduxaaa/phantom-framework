import { describe, expect, it } from 'vitest'
import { checkScopePattern, describePattern, portsOf } from '../scopePatterns'

describe('checkScopePattern', () => {
  it.each([
    ['Example.COM.', 'example.com'],
    ['*.Example.com', '*.example.com'],
    ['https://api.example.com:8443/x', 'api.example.com:8443'],
    ['https://api.example.com/x', 'api.example.com'],
    ['127.0.0.1:8098', '127.0.0.1:8098'],
    ['*.example.com:443', '*.example.com:443'],
    ['[::1]:8000', '[::1]:8000'],
    ['10.0.0.5', '10.0.0.5'],
    ['[::1]', '::1'],
    ['10.0.0.0/24', '10.0.0.0/24'],
    ['2001:db8::/32', '2001:db8::/32'],
  ])('accepts %s as %s', (input, pattern) => {
    expect(checkScopePattern(input)).toEqual({ pattern })
  })

  it.each(['', '*example.com', 'a.*.example.com', '*', 'example.com:0', 'example.com:70000', '*.10.0.0.1', '10.0.0.0/33', 'bad host.com', '127.0.0.1127.0.0.1', '10.0.0', 'host.42'])('refuses %j', (input) => {
    expect(checkScopePattern(input)).toHaveProperty('error')
  })
})

describe('describePattern', () => {
  it('explains coverage', () => {
    expect(describePattern('*.example.com')).toContain('not example.com itself')
    expect(describePattern('10.0.0.0/24')).toContain('range')
    expect(describePattern('example.com')).toBe('Covers this host only')
    expect(describePattern('127.0.0.1:8098')).toBe('Covers this address, port 8098 only')
  })
})

describe('portsOf', () => {
  it('names a limit only when nothing wider covers the host', () => {
    expect(portsOf('127.0.0.1', ['127.0.0.1:8098', '127.0.0.1:80', 'a.test'])).toEqual([80, 8098])
    expect(portsOf('127.0.0.1', ['127.0.0.1:8098', '127.0.0.1'])).toBe('every')
    expect(portsOf('10.0.0.7', ['10.0.0.7:80', '10.0.0.0/24'])).toBe('every')
    expect(portsOf('10.0.1.7', ['10.0.1.7:80', '10.0.0.0/24'])).toEqual([80])
    expect(portsOf('api.a.test', ['*.a.test:443'])).toEqual([443])
    expect(portsOf('api.a.test', ['*.a.test', 'api.a.test:1'])).toBe('every')
    expect(portsOf('::1', ['[::1]:8000', '2001:db8::/32'])).toBe('every')
    expect(portsOf('b.test', ['a.test'])).toEqual([])
  })
})
