/**
 * Pure helpers for the scan page: durations, finding counts read from the
 * log, stage progress, what a finished scan covered and what it was asked to do.
 */

import type { ScanLogLine } from '@/api/types'
import type { Fact } from '@/components/molecules/PFactStrip.vue'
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
    return Number.isInteger(seconds) ? `${seconds}s` : `${seconds.toFixed(1)}s`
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

/**
 * What a scan covered, as the few numbers its page opens with. An engine
 * that did not run has none.
 */
export function scanFacts(scan: ScanRecord): Fact[] {
  const facts: Fact[] = [{ label: 'Findings', value: scan.findings_count.toLocaleString() }]
  const crawler = scan.summary.crawler as Record<string, number> | undefined
  const signature = scan.summary.signature as Record<string, number> | undefined

  if (crawler) {
    const inputs = [
      crawler.endpoints ? counted(crawler.endpoints, 'endpoint') : '',
      crawler.parameters ? counted(crawler.parameters, 'parameter') : '',
      crawler.forms ? counted(crawler.forms, 'form') : '',
    ].filter(Boolean)

    facts.push({ label: 'Pages crawled', value: (crawler.pages_crawled ?? 0).toLocaleString(), hint: inputs.join(', ') || undefined })
  }

  if (signature) {
    facts.push({
      label: 'Signatures run',
      value: (signature.signatures ?? 0).toLocaleString(),
      hint:  signature.errors ? `${signature.errors} could not run` : undefined,
      warn:  Boolean(signature.errors),
    })
  }

  if (scan.duration_seconds !== null) {
    facts.push({ label: 'Took', value: formatDuration(scan.duration_seconds) })
  }

  return facts
}

/**
 * Where the requests of a scan went: how many are in the proxy history,
 * and whether any could not be kept.
 */
function historyText(scan: ScanRecord): string {
  if (!scan.config.http?.record_history) {
    return ''
  }

  const summary = scan.summary as { recorded_requests?: number; lost_requests?: number } | null
  const kept = summary?.recorded_requests

  if (kept === undefined) {
    return 'Requests go to Proxy'
  }

  return summary?.lost_requests ? `${counted(kept, 'request')} in Proxy, ${summary.lost_requests} not kept` : `${counted(kept, 'request')} in Proxy`
}

export interface SetupLine {
  label: string
  value: string
}

/**
 * What a scan was asked to do, from its saved settings.
 */
export function scanSetup(scan: ScanRecord): SetupLine[] {
  const { crawl, signatures, http } = scan.config
  const chosen = signatures?.ids?.length ? counted(signatures.ids.length, 'chosen signature') : [...(signatures?.severities ?? []), ...(signatures?.tags ?? [])].join(', ') || 'All that are on'

  return [
    { label: 'Start',      value: scan.url },
    { label: 'Runs',       value: enginesText(scan.engines) },
    { label: 'Crawl',      value: scan.engines.includes('crawler') && crawl ? `${crawl.depth} deep, up to ${counted(crawl.max_pages, 'page')}` : '' },
    { label: 'Signatures', value: scan.engines.includes('signature') ? chosen : '' },
    { label: 'Speed',      value: http?.concurrency ? `${http.concurrency} at a time` : '' },
    { label: 'Signed in',  value: http?.session_profile_id ? 'With a saved session' : '' },
    { label: 'History',    value: historyText(scan) },
  ].filter((line) => line.value)
}
