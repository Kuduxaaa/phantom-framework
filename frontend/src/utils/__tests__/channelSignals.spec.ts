import { describe, expect, it } from 'vitest'
import { channelSignals, shortCount } from '@/utils/channelSignals'
import type { WorkspaceStats } from '@/types'

const stats = (over: Partial<WorkspaceStats> = {}): WorkspaceStats => ({
  targets: 0, findings: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, scans_running: 0, ...over,
})

describe('channelSignals', () => {
  it('shows nothing for an empty workspace with the proxy off', () => {
    expect(channelSignals({ stats: stats(), capturing: false })).toEqual({})
  })

  it('marks the proxy live only while it captures here', () => {
    expect(channelSignals({ stats: null, capturing: true })).toEqual({ proxy: { live: true } })
  })

  it('counts running scans, targets and findings', () => {
    const signals = channelSignals({ stats: stats({ scans_running: 2, targets: 14, findings: 3, medium: 3 }), capturing: false })

    expect(signals.scans).toEqual({ count: 2, live: true })
    expect(signals.targets).toEqual({ count: 14 })
    expect(signals.findings).toEqual({ count: 3, hot: false })
  })

  it('marks findings hot while any is critical or high', () => {
    expect(channelSignals({ stats: stats({ findings: 2, high: 1 }), capturing: false }).findings?.hot).toBe(true)
  })
})

describe('shortCount', () => {
  it('caps at 999+', () => {
    expect(shortCount(42)).toBe('42')
    expect(shortCount(1200)).toBe('999+')
  })
})
