import { describe, expect, it } from 'vitest'
import { factText } from '@/utils/diagnostics'
import { formatBytes } from '@/utils/format'
import { placeOf, queryOf } from '@/utils/settingsSections'

describe('factText', () => {
  it('writes sizes, flags and values, and leaves empty ones out', () => {
    expect(factText('free_bytes', 2048)).toBe(`free ${formatBytes(2048)}`)
    expect(factText('bridge_sweeper', true)).toBe('bridge sweeper yes')
    expect(factText('current', 'a7c3e9f1d2b4')).toBe('current a7c3e9f1d2b4')
    expect(factText('head', null)).toBeNull()
    expect(factText('waiting', { high: 2, low: 0 })).toBe('waiting: high 2, low 0')
    expect(factText('waiting', {})).toBeNull()
  })
})

describe('diagnostics section', () => {
  it('has its own address', () => {
    expect(placeOf({ section: 'diagnostics' }).section).toBe('diagnostics')
    expect(queryOf('diagnostics')).toEqual({ section: 'diagnostics' })
  })
})
