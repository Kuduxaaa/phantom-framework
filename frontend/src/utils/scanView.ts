/**
 * Pure helpers for the scan page: durations, stage progress, how a scan ended
 * and what it was asked to do. What it left out is in `scanCoverage.ts`.
 */

import type { IconName } from '@/components/icons/icon-paths'
import { activeLocale, t, tn, type MessageKey } from '@/i18n'
import type { ScanRecord, ScanStatus } from '@/types'
import { checkTitle, isBuiltIn } from './scanStages'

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
 * Overall completion of the reported stages, 0 to 100.
 */
export function stagePercent(stages: StageProgress[]): number {
  const done = stages.reduce((sum, stage) => sum + stage.done, 0)
  const total = stages.reduce((sum, stage) => sum + stage.total, 0)

  return total > 0 ? Math.min(100, (done / total) * 100) : 0
}

const SCAN_ICON: Partial<Record<ScanStatus, IconName>> = {
  COMPLETED: 'check',
  FAILED:    'close',
  CANCELLED: 'stop',
  PAUSED:    'pause',
}

export function scanIcon(scan: ScanRecord): IconName {
  if (scan.status === 'COMPLETED' && scan.summary.coverage?.reasons?.length) return 'dot'
  return SCAN_ICON[scan.status] ?? 'dot'
}

const ENGINES = ['crawler', 'signature', 'research']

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
  const checks = engines.filter(isBuiltIn)
  const names = engines.flatMap((name) => {
    if (!isBuiltIn(name)) {
      return [ENGINES.includes(name) ? t(`scans.engine.${name}` as MessageKey) : name]
    }

    return checks.length === 1 ? [t('scans.engine.check', { name: checkTitle(name).toLowerCase() })] : name === checks[0] ? [t('scans.engine.checks')] : []
  })
  const said = new Intl.ListFormat(activeLocale(), { type: 'conjunction' }).format(names) || t('scans.engine.scan')

  return said.charAt(0).toUpperCase() + said.slice(1)
}

/**
 * Where a scan began, without the slash an address of a site ends in.
 */
export function scanOrigin(scan: Pick<ScanRecord, 'url' | 'target_identifier'>): string {
  try {
    const url = new URL(scan.url)

    return url.pathname === '/' && !url.search ? url.origin : `${url.origin}${url.pathname}`
  } catch {
    return scan.target_identifier || scan.url
  }
}

export interface ScanRun {
  scan:  ScanRecord
  times: number
}

/**
 * Scans, newest first, with failures of one address in a row as one entry
 * that holds the latest of them.
 */
export function foldFailures(scans: ScanRecord[]): ScanRun[] {
  const runs: ScanRun[] = []

  for (const scan of scans) {
    const last = runs[runs.length - 1]

    if (last && scan.status === 'FAILED' && last.scan.status === 'FAILED' && scanOrigin(scan) === scanOrigin(last.scan)) {
      last.times += 1
    } else {
      runs.push({ scan, times: 1 })
    }
  }

  return runs
}

/**
 * The sites scans of one target began at, latest first: a host can serve a
 * different application on every port.
 */
export function scannedSites(scans: Pick<ScanRecord, 'url'>[]): string[] {
  const sites = scans.flatMap((scan) => {
    try {
      return [new URL(scan.url).origin]
    } catch {
      return []
    }
  })

  return [...new Set(sites)]
}

const OUTCOMES = ['completed_no_findings', 'insufficient_coverage', 'authentication_required', 'partially_completed', 'discovery_only', 'failed']

/**
 * How far the scan got, in two words; empty when it met no limit that has
 * a name.
 */
export function outcomeLabel(scan: ScanRecord): string {
  const known = String(scan.summary.coverage?.outcome ?? '')

  return OUTCOMES.includes(known) ? t(`scans.outcome.${known}` as MessageKey) : ''
}

/**
 * The scan outcome, including limits on what it covered.
 */
export function outcomeText(scan: ScanRecord): string {
  const label = outcomeLabel(scan)

  if (label) {
    return scan.findings_count ? `${label} · ${tn('scans.page.found', scan.findings_count)}` : label
  }

  if (scan.status !== 'COMPLETED') {
    return t(`scans.status.${scan.status}`)
  }

  return scan.findings_count ? tn('scans.page.found', scan.findings_count) : t('scans.outcome.unavailable')
}

/**
 * What an empty result does and does not mean.
 */
export function nothingFound(scan: ScanRecord): string {
  const outcome = scan.summary.coverage?.outcome

  if (['QUEUED', 'RUNNING', 'PAUSED'].includes(scan.status)) {
    return t('coverage.nothing.live')
  }

  if (scan.findings_count) {
    return t('coverage.nothing.recorded')
  }

  if (scan.status !== 'COMPLETED') {
    return t('coverage.nothing.stopped')
  }

  if (scan.summary.coverage?.reasons?.length) {
    return t('coverage.nothing.limited')
  }

  return t(outcome === 'completed_no_findings' ? 'coverage.nothing.clean' : outcome === 'discovery_only' ? 'coverage.nothing.discovery' : 'coverage.nothing.unknown')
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
    return t('scans.asked.toProxy')
  }

  return [tn('scans.asked.inProxy', kept), summary?.lost_requests ? t('scans.asked.notKept', { count: summary.lost_requests }) : ''].filter(Boolean).join(', ')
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
  const chosen = signatures?.ids?.length ? tn('scans.asked.chosen', signatures.ids.length) : [...(signatures?.severities ?? []), ...(signatures?.tags ?? [])].join(', ') || t('scans.asked.allOn')
  const pace = http?.concurrency ? [t('scans.asked.atATime', { count: http.concurrency }), http.requests_per_second ? tn('scans.asked.aSecond', http.requests_per_second) : ''] : []

  return [
    { label: t('scans.asked.start'),      value: scan.url },
    { label: t('scans.asked.runs'),       value: enginesText(scan.engines) },
    { label: t('scans.asked.checks'),     value: scan.engines.filter(isBuiltIn).map(checkTitle).join(', ') },
    { label: t('scans.asked.crawl'),      value: scan.engines.includes('crawler') && crawl ? tn('scans.asked.crawlUpTo', crawl.max_pages, { depth: crawl.depth }) : '' },
    { label: t('scans.asked.signatures'), value: scan.engines.includes('signature') ? chosen : '' },
    { label: t('scans.asked.speed'),      value: pace.filter(Boolean).join(', ') },
    { label: t('scans.asked.signedIn'),   value: http?.session_profile_id ? t('scans.asked.withSession') : '' },
    { label: t('scans.asked.headers'),    value: Object.keys(http?.headers ?? {}).join(', ') },
    { label: t('scans.asked.history'),    value: historyText(scan) },
  ].filter((line) => line.value)
}
