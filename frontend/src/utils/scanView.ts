/**
 * Pure helpers for the scan page: durations, finding counts read from the
 * log, stage progress and the finished-scan engine summary.
 */

import type { ScanLogLine } from '@/api/types'
import type { IconName } from '@/components/icons/icon-paths'
import type { ScanRecord, ScanStatus } from '@/types'

export type MatchSeverity = 'critical' | 'high' | 'medium' | 'low'

export const MATCH_SEVERITIES: MatchSeverity[] = ['critical', 'high', 'medium', 'low']

const SEVERITY_PREFIX = /^\[(critical|high|medium|low|info)\]/i

export interface StageProgress {
  name:  string
  done:  number
  total: number
}

/**
 * Human duration: "4.2s", "3m 5s", "1h 12m".
 */
export function formatDuration(seconds: number): string {
  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`
  }

  const minutes = Math.floor(seconds / 60)
  const rest = Math.round(seconds % 60)

  return minutes < 60 ? `${minutes}m ${rest}s` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`
}

/**
 * Findings per severity, read from the `[severity]` prefix of finding lines.
 */
export function findingCounts(lines: ScanLogLine[]): Record<MatchSeverity, number> {
  const counts: Record<MatchSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 }

  for (const line of lines) {
    if (line.level !== 'finding') {
      continue
    }

    const severity = SEVERITY_PREFIX.exec(line.text)?.[1]?.toLowerCase()

    if (severity && severity in counts) {
      counts[severity as MatchSeverity] += 1
    }
  }

  return counts
}

/**
 * Overall completion of the reported stages, 0 to 100.
 */
export function stagePercent(stages: StageProgress[]): number {
  const done = stages.reduce((sum, stage) => sum + stage.done, 0)
  const total = stages.reduce((sum, stage) => sum + stage.total, 0)

  return total > 0 ? Math.min(100, (done / total) * 100) : 0
}

export const SCAN_ICON: Partial<Record<ScanStatus, IconName>> = {
  COMPLETED: 'check',
  FAILED:    'close',
  CANCELLED: 'stop',
  PAUSED:    'pause',
}

const ENGINES: Record<string, string> = {
  crawler:   'crawl',
  signature: 'signatures',
}

/**
 * A count with its noun: "1 page", "4 pages".
 */
export function counted(value: number, one: string, many = `${one}s`): string {
  return `${value.toLocaleString()} ${value === 1 ? one : many}`
}

/**
 * What a scan runs, in words: "Crawl and signatures".
 */
export function enginesText(engines: string[]): string {
  const said = engines.map((name) => ENGINES[name] ?? name).join(' and ') || 'scan'

  return said.charAt(0).toUpperCase() + said.slice(1)
}

/**
 * How a scan ended, in two words.
 */
export function outcomeText(scan: ScanRecord): string {
  if (scan.status !== 'COMPLETED') {
    return scan.status.charAt(0) + scan.status.slice(1).toLowerCase()
  }

  return scan.findings_count ? counted(scan.findings_count, 'finding') : 'Nothing found'
}

export interface ScanStep {
  title:  string
  detail: string
}

/**
 * What each engine did, from a finished scan's summary, one sentence per
 * engine. Counts that are zero are left out.
 */
export function engineSteps(data: Record<string, unknown>): ScanStep[] {
  const steps: ScanStep[] = []
  const crawler = data.crawler as Record<string, number> | undefined
  const signature = data.signature as Record<string, number> | undefined

  if (crawler) {
    const found = [
      crawler.endpoints ? counted(crawler.endpoints, 'place to inject', 'places to inject') : '',
      crawler.parameters ? counted(crawler.parameters, 'parameter') : '',
      crawler.forms ? counted(crawler.forms, 'form') : '',
    ].filter(Boolean)

    steps.push({ title: `Crawled ${counted(crawler.pages_crawled ?? 0, 'page')}`, detail: found.join(', ') })
  }

  if (signature) {
    const matched = signature.matched ? `${signature.matched} matched` : 'None matched'

    steps.push({ title: `Ran ${counted(signature.signatures ?? 0, 'signature')}`, detail: signature.errors ? `${matched}, ${signature.errors} could not run` : matched })
  }

  return steps
}
