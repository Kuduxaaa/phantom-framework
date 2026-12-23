/**
 * What a module row of the sidebar shows at its end, so a module's state
 * reads without opening it: a live dot while the proxy captures into
 * this vault or a scan runs, and how many targets and findings the
 * vault holds (findings marked hot while any is critical or high).
 */

import type { VaultStats } from '@/types'

export interface ChannelSignal {
  count?: number
  live?:  boolean
  hot?:   boolean
}

export interface SignalFacts {
  stats:     VaultStats | null | undefined
  capturing: boolean
}

/**
 * The signal of every vault module that has one, by its view id.
 */
export function channelSignals(facts: SignalFacts): Record<string, ChannelSignal> {
  const signals: Record<string, ChannelSignal> = {}
  const stats = facts.stats

  if (facts.capturing) {
    signals.proxy = { live: true }
  }

  if (!stats) {
    return signals
  }

  if (stats.scans_running > 0) {
    signals.scans = { count: stats.scans_running, live: true }
  }

  if (stats.targets > 0) {
    signals.targets = { count: stats.targets }
  }

  if (stats.findings > 0) {
    signals.findings = { count: stats.findings, hot: stats.critical + stats.high > 0 }
  }

  return signals
}

/**
 * A count as the row prints it: up to 999, then "999+".
 */
export function shortCount(value: number): string {
  return value > 999 ? '999+' : String(value)
}
