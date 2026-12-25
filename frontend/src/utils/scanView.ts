/**
 * Pure helpers for the scan page: durations, stage progress, what a finished scan covered and what it was asked to do.
 */

import type { Fact } from '@/components/molecules/PFactStrip.vue'
import type { SitePage } from '@/api/trafficTypes'
import type { IconName } from '@/components/icons/icon-paths'
import type { ScanRecord, ScanStatus } from '@/types'
import { isNamed } from './scanSite'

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

export const SCAN_ICON: Partial<Record<ScanStatus, IconName>> = {
  COMPLETED: 'check',
  FAILED:    'close',
  CANCELLED: 'stop',
  PAUSED:    'pause',
}

const ENGINES: Record<string, string> = {
  crawler:   'crawl',
  signature: 'signatures',
  research:  'research',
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
  const said = new Intl.ListFormat('en', { type: 'conjunction' }).format(engines.map((name) => ENGINES[name] ?? name)) || 'scan'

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
 * What a scan covered, as the few numbers its page opens with. Pages and
 * parameters are counted as the Site tab shows them: a page once, however
 * many addresses lead to it. An engine that did not run has none.
 *
 * @param site - Pages of the scan's traffic, once they are read.
 */
export function scanFacts(scan: ScanRecord, site: SitePage[] = []): Fact[] {
  const facts: Fact[] = []
  const crawler = scan.summary.crawler as Record<string, number> | undefined
  const signature = scan.summary.signature as Record<string, number> | undefined

  if (crawler) {
    const pages = site.length ? site.filter((page) => isNamed(page.url)) : undefined
    const parameters = pages ? pages.reduce((sum, page) => sum + page.params.length, 0) : crawler.parameters
    const inputs = [
      parameters ? counted(parameters, 'parameter') : '',
      crawler.forms ? counted(crawler.forms, 'form') : '',
    ].filter(Boolean)

    if (crawler.browser_urls) {
      inputs.push(`${counted(crawler.browser_urls, 'address', 'addresses')} from the browser`)
    }

    const tried = crawler.addresses_tried ?? 0

    if (tried > (pages?.length ?? crawler.pages_crawled ?? 0)) {
      inputs.push(`${counted(tried, 'address', 'addresses')} tried`)
    }

    facts.push({ label: 'Pages found', value: (pages?.length ?? crawler.pages_crawled ?? 0).toLocaleString(), hint: inputs.join(', ') || undefined })
  }

  if (signature) {
    const failed = signature.errors ?? 0
    const skipped = signature.skipped ?? 0
    const missing = [failed ? `${failed} failed` : '', skipped ? `${skipped} skipped` : ''].filter(Boolean)

    facts.push({
      label: 'Signatures run',
      value: Math.max((signature.signatures ?? 0) - failed - skipped, 0).toLocaleString(),
      hint:  missing.join(', ') || undefined,
      warn:  failed > 0,
    })
  }

  if (scan.duration_seconds !== null) {
    facts.push({ label: 'Took', value: formatDuration(scan.duration_seconds) })
  }

  return facts
}

/**
 * What an empty result does and does not mean.
 */
export function nothingFound(scan: ScanRecord): string {
  if (['QUEUED', 'RUNNING', 'PAUSED'].includes(scan.status)) {
    return 'Nothing found so far. Findings appear here as the scan records them.'
  }

  if (scan.status !== 'COMPLETED') {
    return 'It stopped before it recorded anything.'
  }

  if (scan.findings_count) {
    return 'Its findings were recorded before or have been deleted.'
  }

  return !scan.engines.includes('signature')
    ? 'This scan only looked for pages; no signature was run.'
    : 'No signature matched. That says nothing about access control or business logic: look at those by hand, or ask the agent.'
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
    { label: 'Speed',      value: http?.concurrency ? `${http.concurrency} at a time${http.requests_per_second ? `, at most ${counted(http.requests_per_second, 'request')} a second` : ''}` : '' },
    { label: 'Signed in',  value: http?.session_profile_id ? 'With a saved session' : '' },
    { label: 'History',    value: historyText(scan) },
  ].filter((line) => line.value)
}
