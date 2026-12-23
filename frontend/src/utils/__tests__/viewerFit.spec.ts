import { describe, expect, it } from 'vitest'
import { NARROW_VIEWER, isNarrowViewer, wrapPreference } from '@/utils/viewer/fit'

describe('message viewer fit', () => {
  it('treats an unmeasured viewer as wide', () => {
    expect(isNarrowViewer(0)).toBe(false)
    expect(wrapPreference(0)).toBe('wrap')
  })

  it('uses the narrow wrap preference below the threshold', () => {
    expect(wrapPreference(380)).toBe('wrapNarrow')
    expect(wrapPreference(NARROW_VIEWER - 1)).toBe('wrapNarrow')
    expect(wrapPreference(NARROW_VIEWER)).toBe('wrap')
  })
})
