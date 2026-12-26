/**
 * Pure helpers for the scan page: durations, stage progress, what a finished scan covered and what it was asked to do.
 */

import type { IconName } from '@/components/icons/icon-paths'
import { t, tn, type MessageKey } from '@/i18n'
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
  const checks = engines.filter(isBuiltIn)
  const names = engines.flatMap((name) => {
    if (!isBuiltIn(name)) {
      return [ENGINES[name] ?? name]
    }

    return checks.length === 1 ? [`${checkTitle(name).toLowerCase()} check`] : name === checks[0] ? ['built-in checks'] : []
  })
  const said = new Intl.ListFormat('en', { type: 'conjunction' }).format(names) || 'scan'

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

const OUTCOMES = ['completed_no_findings', 'insufficient_coverage', 'authentication_required', 'partially_completed', 'discovery_only', 'failed']

const COVERAGE_REASONS: Record<string, string> = {
  session_rejected: 'The configured session was unavailable or rejected.',
  authentication_response: 'The target returned authentication errors.',
  redirect_to_password_page: 'The crawl was redirected to a page with a password field.',
  no_crawl_responses: 'The crawler recorded no usable responses.',
  session_unverified: 'The crawler could not verify the configured session.',
  no_crawler_endpoints: 'The crawler produced no recognized endpoints for signature checks.',
  browser_unavailable: 'Browser discovery could not finish.',
  crawler_address_limit: 'The crawler reached its address limit with addresses still queued.',
  form_inventory_limit: 'The form inventory reached its storage limit. Counts include forms omitted from the list.',
  no_successful_signature_checks: 'No signature check completed successfully.',
  signature_checks_skipped: 'Some signature checks were skipped.',
  signature_checks_failed: 'Some signature checks failed.',
  signature_preparation_skips: 'Some selected signatures could not be prepared.',
  research_incomplete: 'The research stage did not finish.',
  access_skipped: 'The access-control stage was skipped.',
  access_stopped: 'The access-control stage stopped early.',
  access_not_reported: 'The requested access-control stage reported no result.',
  transport_errors: 'Some requests had transport errors.',
  crawler_auth_parse_errors: 'Some HTML responses could not be checked for authentication forms.',
  history_write_error: 'Some exchanges could not be saved to HTTP history.',
  cancelled: 'The scan was cancelled.',
}

export function coverageReasons(scan: ScanRecord): string[] {
  const reasons = (scan.summary.coverage?.reasons ?? []) as string[]
  return reasons.map((reason) => COVERAGE_REASONS[reason] ?? reason)
}

/** The scan outcome, including limits on what it covered. */
export function outcomeText(scan: ScanRecord): string {
  const known = String(scan.summary.coverage?.outcome ?? '')
  const label = OUTCOMES.includes(known) ? t(`scans.outcome.${known}` as MessageKey) : ''

  if (label) {
    return scan.findings_count ? `${label} · ${tn('scans.page.found', scan.findings_count)}` : label
  }

  if (scan.status !== 'COMPLETED') {
    return t(`scans.status.${scan.status}`)
  }

  return scan.findings_count ? tn('scans.page.found', scan.findings_count) : t('scans.outcome.unavailable')
}

/**
 * One thing a scan covered, in words, with more of it in `hint`.
 */
export interface ScanFact {
  text:  string
  hint?: string
  warn?: boolean
}

/**
 * Crawler counts come from the crawler rather than the combined traffic map.
 */
export function scanFacts(scan: ScanRecord): ScanFact[] {
  const facts: ScanFact[] = []
  const crawler = scan.summary.crawler as Record<string, number> | undefined
  const signature = scan.summary.signature as Record<string, number> | undefined
  const reasons = coverageReasons(scan)

  if (reasons.length) {
    facts.push({ text: outcomeText(scan), hint: reasons.join(' '), warn: true })
  }

  if (crawler) {
    const recognized = crawler.input_points ?? crawler.parameters
    const inputs = [
      recognized !== undefined ? counted(recognized, 'recognized input') : '',
      crawler.forms ? counted(crawler.forms, 'form') : '',
    ].filter(Boolean)

    if (crawler.browser_urls) {
      inputs.push(`${counted(crawler.browser_urls, 'address', 'addresses')} from the browser`)
    }

    const tried = crawler.addresses_tried ?? 0

    if (tried > (crawler.pages_crawled ?? 0)) {
      inputs.push(`${counted(tried, 'address', 'addresses')} tried`)
    }

    facts.push({ text: tn('scans.stage.read', crawler.pages_crawled ?? 0), hint: inputs.join(', ') || undefined })
  }

  if (signature?.errors) {
    facts.push({ text: tn('scans.page.failedSignatures', signature.errors), warn: true })
  }

  if (scan.duration_seconds !== null) {
    facts.push({ text: formatDuration(scan.duration_seconds), hint: t('scans.page.tookHint') })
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

  const reasons = coverageReasons(scan)
  if (reasons.length) {
    return `${outcomeText(scan)}. ${reasons.join(' ')}`
  }

  if (scan.status !== 'COMPLETED') {
    return 'It stopped before it recorded anything.'
  }

  if (scan.findings_count) {
    return 'Its findings were recorded before or have been deleted.'
  }

  if (scan.summary.coverage?.outcome === 'completed_no_findings') {
    return 'The completed checks recorded no findings on the resources they reached.'
  }

  return scan.summary.coverage?.outcome === 'discovery_only'
    ? 'This run mapped resources.'
    : 'Coverage information is unavailable for this run.'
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

export function scanCoverageDetails(scan: ScanRecord): SetupLine[] {
  const { crawler, signature, signature_preparation: preparation, request_metrics: requests, coverage, access_skipped: accessSkipped } = scan.summary
  const rows: SetupLine[] = []
  const add = (label: string, value: number | string | undefined) => {
    if (value !== undefined && value !== '') rows.push({ label, value: value.toLocaleString() })
  }
  const distribution = (counts: Record<string, number> | undefined) => Object.entries(counts ?? {})
    .map(([key, count]) => `${key.replaceAll('_', ' ')} (${count.toLocaleString()})`).join(', ')

  add('Crawler addresses attempted', crawler?.addresses_tried)
  add('Crawler responses read', crawler?.pages_crawled)
  add('Form observations', crawler?.forms)
  add('Distinct forms saved', crawler?.form_inventory?.length)
  add('Form fields by method', distribution(crawler?.form_fields_by_method))
  add('Recognized crawler inputs', crawler?.input_points ?? crawler?.parameters)
  if (crawler?.input_points !== undefined) add('GET inputs', crawler.parameters)
  add('Crawler endpoint entries', crawler?.endpoints)
  add('Scripts read', crawler?.scripts_read)
  add('Files to look at', crawler?.files)
  add('Observed HTTP exchanges', requests?.observed_requests ?? scan.summary.recorded_requests)
  add('HTTP response distribution', distribution(requests?.http_statuses))
  if (requests) {
    add('Repeated method and URL pairs', `${requests.repeat_count_is_lower_bound ? 'At least ' : ''}${requests.repeated_method_urls.toLocaleString()}`)
    add('Crawler authentication responses', requests.crawler_auth_responses)
    if (requests.crawler_auth_parse_errors) add('Authentication page parsing errors', requests.crawler_auth_parse_errors)
    add('Addresses redirected to password pages', requests.crawler_redirects_to_password_pages)
  }
  add('Signatures selected', preparation?.selected)
  add('Signature checks attempted', coverage?.signature_checks?.attempted)
  add('Signature checks succeeded', coverage?.signature_checks?.succeeded)
  add('Signature checks failed', coverage?.signature_checks?.failed)
  add('Signature checks skipped', coverage?.signature_checks?.skipped)
  add('Signature skip reasons', distribution(signature?.skip_reasons))
  add('Execution error stage', scan.summary.execution_error_stage)
  if (preparation?.invalid) add('Invalid signatures skipped', preparation.invalid)
  if (preparation?.missing_collection) add('Missing signature collections', preparation.missing_collection)
  if (typeof accessSkipped === 'string') add('Access control skipped', accessSkipped.replaceAll('_', ' '))
  return rows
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
    { label: 'Checks',     value: scan.engines.filter(isBuiltIn).map(checkTitle).join(', ') },
    { label: 'Crawl',      value: scan.engines.includes('crawler') && crawl ? `${crawl.depth} deep, up to ${counted(crawl.max_pages, 'page')}` : '' },
    { label: 'Signatures', value: scan.engines.includes('signature') ? chosen : '' },
    { label: 'Speed',      value: http?.concurrency ? `${http.concurrency} at a time${http.requests_per_second ? `, at most ${counted(http.requests_per_second, 'request')} a second` : ''}` : '' },
    { label: 'Signed in',  value: http?.session_profile_id ? 'With a saved session' : '' },
    { label: 'Headers',    value: Object.keys(http?.headers ?? {}).join(', ') },
    { label: 'History',    value: historyText(scan) },
  ].filter((line) => line.value)
}

/**
 * Whether a finished scan without findings had no input of the site to
 * test: its crawl found none, so the checks only asked usual addresses
 * and an empty result says little.
 */
export function testedLittle(scan: ScanRecord): boolean {
  const { crawler, signature } = scan.summary ?? {}

  return scan.status === 'COMPLETED' && !scan.findings_count && Boolean(signature) && crawler?.endpoints === 0
}
