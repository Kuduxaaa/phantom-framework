import { describe, expect, it } from 'vitest'
import { isKey, physicalCode } from '@/utils/keys'

describe('layout independent shortcuts', () => {
  it('maps shortcut characters to physical keys', () => {
    expect(physicalCode('k')).toBe('KeyK')
    expect(physicalCode('.')).toBe('Period')
    expect(physicalCode('3')).toBe('Digit3')
    expect(physicalCode('Escape')).toBeNull()
  })

  it('matches the Latin character and the same key in a non-Latin layout', () => {
    expect(isKey({ key: 'k', code: 'KeyK' }, 'k')).toBe(true)
    expect(isKey({ key: 'K', code: 'KeyK' }, 'k')).toBe(true)
    expect(isKey({ key: 'κ', code: 'KeyK' }, 'k')).toBe(true)
    expect(isKey({ key: 'ξ', code: 'KeyJ' }, 'j')).toBe(true)
    expect(isKey({ key: 'ю', code: 'Period' }, '.')).toBe(true)
    expect(isKey({ key: 'Escape', code: 'Escape' }, 'Escape')).toBe(true)
  })

  it('does not take another Latin character on the same position', () => {
    expect(isKey({ key: 'z', code: 'KeyY' }, 'y')).toBe(false)
    expect(isKey({ key: 'b', code: 'KeyK' }, 'k')).toBe(false)
  })
})
