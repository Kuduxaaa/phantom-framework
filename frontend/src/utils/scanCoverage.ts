/**
 * What a finished scan did not reach, each with why it matters and the
 * step that closes it, and the numbers behind them. The reasons come from
 * the backend (`app/core/scan_coverage.py`); one it adds later is shown
 * by its name until it has words here.
 */

import { t, tn, type MessageKey } from '@/i18n'
import type { ScanRecord } from '@/types'
import { researchNote } from './scanStages'

export type GapAction = 'newScan' | 'signIn' | 'accounts' | 'addAccount' | 'browser' | 'callbacks' | 'signatures' | 'scope' | 'activity'

export interface ScanGap {
  key:     string
  title:   string
  text:    string
  action?: GapAction
}

export interface CoverageNumber {
  key:   string
  label: string
  value: string
}

const ACTIONS: Record<string, GapAction> = {
  session_rejected:               'accounts',
  authentication_response:        'signIn',
  redirect_to_password_page:      'signIn',
  no_crawl_responses:             'activity',
  session_unverified:             'accounts',
  no_crawler_endpoints:           'browser',
  crawler_address_limit:          'newScan',
  no_successful_signature_checks: 'activity',
  signature_checks_skipped:       'activity',
  signature_checks_failed:        'activity',
  signature_preparation_skips:    'signatures',
  access_stopped:                 'activity',
  access_not_reported:            'activity',
  transport_errors:               'newScan',
}

const PLAIN = [...Object.keys(ACTIONS), 'browser_unavailable', 'form_inventory_limit', 'research_incomplete', 'crawler_auth_parse_errors', 'history_write_error', 'cancelled']

const say = (key: string): string => t(`coverage.gap.${key}` as MessageKey)

const saying = (key: string, count: number): string => tn(`coverage.gap.${key}` as MessageKey, count)

/**
 * Blind checks are the only ones left out, for want of a callback address.
 */
function onlyBlind(summary: ScanRecord['summary']): boolean {
  const named = Object.keys(summary.signature?.skip_reasons ?? {})

  return named.length === 0 || (named.length === 1 && named[0] === 'callback_unconfigured')
}

function gapOf(reason: string, scan: ScanRecord): ScanGap {
  const { summary, config } = scan
  const action = ACTIONS[reason]

  if (reason === 'authentication_response') {
    const count = Number(summary.needs_sign_in || summary.request_metrics?.crawler_auth_responses || 1)
    const signedIn = Boolean(config.http?.session_profile_id)

    return { key: reason, title: saying(`${reason}.title`, count), text: say(`${reason}.${signedIn ? 'refused' : 'text'}`), action: signedIn ? 'accounts' : action }
  }

  if (reason === 'signature_checks_skipped') {
    const blind = onlyBlind(summary)

    return { key: reason, title: saying(`${reason}.title`, Number(summary.signature?.skipped ?? 1)), text: say(`${reason}.${blind ? 'blind' : 'text'}`), action: blind ? 'callbacks' : action }
  }

  if (reason === 'signature_checks_failed') {
    return { key: reason, title: saying(`${reason}.title`, Number(summary.signature?.errors ?? 1)), text: say(`${reason}.text`), action }
  }

  if (reason === 'access_skipped') {
    const why = String(summary.access_skipped ?? '')

    return {
      key:    reason,
      title:  say(`${reason}.title`),
      text:   say(`${reason}.${why === 'no_accounts' || why === 'no_requests' ? why : 'text'}`),
      action: why === 'no_accounts' ? 'addAccount' : why === 'no_requests' ? 'browser' : undefined,
    }
  }

  if (reason === 'research_incomplete') {
    return { key: reason, title: say(`${reason}.title`), text: researchNote(summary) ?? say(`${reason}.text`) }
  }

  return PLAIN.includes(reason)
    ? { key: reason, title: say(`${reason}.title`), text: say(`${reason}.text`), action }
    : { key: reason, title: reason.replaceAll('_', ' '), text: '' }
}

/**
 * What the scan left out, the most serious first, as the backend orders
 * it. Hosts it kept away from because of the scope come last.
 */
export function scanGaps(scan: ScanRecord): ScanGap[] {
  const reasons = (scan.summary.coverage?.reasons ?? []) as string[]
  const hosts = Array.isArray(scan.summary.blocked_hosts) ? (scan.summary.blocked_hosts as string[]).filter(Boolean) : []
  const gaps = reasons.map((reason) => gapOf(reason, scan))

  if (hosts.length) {
    gaps.push({ key: 'refused', title: saying('refused.title', hosts.length), text: t('coverage.gap.refused.text', { hosts: hosts.join(', ') }), action: 'scope' })
  }

  return gaps
}

export interface CoverageSplit {
  key:   string
  title: string
  parts: { key: string; label: string; count: number; tone: 'strong' | 'middle' | 'soft' | 'wrong' }[]
}

const ANSWERS: Record<string, CoverageSplit['parts'][number]['tone']> = { '2': 'strong', '3': 'middle', '4': 'soft', '5': 'wrong' }

/**
 * The two totals worth seeing as a whole: how the site answered and how
 * the signature checks ended. One the scan did not keep is left out.
 */
export function coverageSplits(scan: ScanRecord): CoverageSplit[] {
  const statuses = Object.entries((scan.summary.request_metrics?.http_statuses ?? {}) as Record<string, number>)
  const checks = scan.summary.coverage?.signature_checks

  const answers: CoverageSplit = {
    key:   'answers',
    title: t('coverage.split.answers'),
    parts: Object.entries(ANSWERS).map(([first, tone]) => ({
      key:   first,
      label: t(`coverage.split.status${first}` as MessageKey),
      count: statuses.reduce((sum, [status, count]) => (status.startsWith(first) ? sum + count : sum), 0),
      tone,
    })),
  }

  const signatures: CoverageSplit = {
    key:   'checks',
    title: t('coverage.split.checks'),
    parts: [
      { key: 'succeeded', label: t('coverage.split.succeeded'), count: checks?.succeeded ?? 0, tone: 'strong' },
      { key: 'skipped', label: t('coverage.split.skipped'), count: checks?.skipped ?? 0, tone: 'soft' },
      { key: 'failed', label: t('coverage.split.failed'), count: checks?.failed ?? 0, tone: 'wrong' },
    ],
  }

  return [answers, signatures]
    .map((split) => ({ ...split, parts: split.parts.filter((part) => part.count > 0) }))
    .filter((split) => split.parts.length > 0)
}

function spread(counts: Record<string, number> | undefined): string {
  return Object.entries(counts ?? {}).map(([key, count]) => `${key.replaceAll('_', ' ')} (${count.toLocaleString()})`).join(', ')
}

/**
 * The counts a scan kept about what it reached; those it did not keep are
 * left out.
 */
export function coverageNumbers(scan: ScanRecord): CoverageNumber[] {
  const { crawler, signature, signature_preparation: preparation, request_metrics: requests, coverage, access_skipped: accessSkipped } = scan.summary
  const checks = coverage?.signature_checks
  const repeated = requests?.repeated_method_urls?.toLocaleString()

  const rows: [string, number | string | undefined | null | false][] = [
    ['tried', crawler?.addresses_tried],
    ['read', crawler?.pages_crawled],
    ['forms', crawler?.forms],
    ['formsSaved', crawler?.form_inventory?.length],
    ['fields', spread(crawler?.form_fields_by_method)],
    ['inputs', crawler?.input_points ?? crawler?.parameters],
    ['getInputs', crawler?.input_points !== undefined && crawler?.parameters],
    ['endpoints', crawler?.endpoints],
    ['scripts', crawler?.scripts_read],
    ['files', crawler?.files],
    ['exchanges', requests?.observed_requests ?? scan.summary.recorded_requests],
    ['statuses', spread(requests?.http_statuses)],
    ['repeated', requests?.repeat_count_is_lower_bound ? t('coverage.number.atLeast', { count: repeated }) : repeated],
    ['authResponses', requests?.crawler_auth_responses],
    ['authParse', requests?.crawler_auth_parse_errors || undefined],
    ['authRedirects', requests?.crawler_redirects_to_password_pages],
    ['selected', preparation?.selected],
    ['attempted', checks?.attempted],
    ['succeeded', checks?.succeeded],
    ['failed', checks?.failed],
    ['skipped', checks?.skipped],
    ['skipReasons', spread(signature?.skip_reasons)],
    ['errorStage', scan.summary.execution_error_stage],
    ['invalid', preparation?.invalid || undefined],
    ['collections', preparation?.missing_collection || undefined],
    ['access', typeof accessSkipped === 'string' && accessSkipped.replaceAll('_', ' ')],
  ]

  return rows
    .filter((row): row is [string, number | string] => row[1] !== undefined && row[1] !== null && row[1] !== false && row[1] !== '')
    .map(([name, value]) => ({ key: name, label: t(`coverage.number.${name}` as MessageKey), value: value.toLocaleString() }))
}
