import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { rememberAddress, typedAddress } from '../typedAddress'

describe('typed target addresses', () => {
  beforeEach(() => {
    const kept = new Map<string, string>()

    vi.stubGlobal('localStorage', {
      getItem: (key: string) => kept.get(key) ?? null,
      setItem: (key: string, value: string) => void kept.set(key, value),
    })
  })

  afterEach(() => vi.unstubAllGlobals())

  it('keeps the scheme and port, and nothing secret', () => {
    rememberAddress('127.0.0.1', '127.0.0.1:8098')
    rememberAddress('app.test', 'https://user:pass@app.test:8443/path?token=1')

    expect(typedAddress('127.0.0.1')).toBe('http://127.0.0.1:8098/')
    expect(typedAddress('app.test')).toBe('https://app.test:8443/')
  })

  it('has nothing for a bare host, a wildcard or damaged storage', () => {
    rememberAddress('app.test', 'app.test:8443')
    rememberAddress('app.test', 'app.test')
    rememberAddress('*.app.test', '*.app.test')

    expect(typedAddress('app.test')).toBeNull()
    expect(typedAddress('*.app.test')).toBeNull()

    localStorage.setItem('phantom.typedAddresses', 'not json')
    expect(typedAddress('app.test')).toBeNull()
  })
})
