/**
 * A scan as the stages it goes through: what each does, and whether it is
 * done, running, waiting, was stopped or was left out. Read from the live
 * progress while the scan runs and from its saved summary afterwards.
 */

import type { ScanRecord } from '@/types'
import { t, tn, type MessageKey } from '@/i18n'

export interface ScanStage {
  name:  string
  title: string
  text:  string
  hint?: string
  state: 'done' | 'running' | 'waiting' | 'stopped' | 'skipped'
  share: number
}

type Progress = Record<string, { done: number; total: number }>

const CHECKS = 'checks'

/**
 * The checks the scanner makes on its own, in the order they run. They
 * share one stage: each is short, and a column for every one leaves no
 * room for a name.
 */
export const BUILT_IN = ['reflection', 'headers', 'injection', 'nosqli', 'redirect', 'traversal', 'ssti', 'cmdi', 'phpi', 'xpathi', 'xxe', 'ssrf'] as const

export type BuiltIn = typeof BUILT_IN[number]

export function isBuiltIn(name: string): name is BuiltIn {
  return (BUILT_IN as readonly string[]).includes(name)
}

export function checkTitle(name: BuiltIn): string {
  return t(`scans.check.${name}`)
}

const STAGES = [
  { name: 'crawler',       kept: 'crawler',   get title() { return t('scans.stage.crawl') }, get text() { return t('scans.stage.crawlText') } },
  { name: CHECKS,          kept: CHECKS,      get title() { return t('scans.stage.checks') }, get text() { return t('scans.stage.checksText') } },
  { name: 'signature',     kept: 'signature', get title() { return t('scans.stage.signatures') }, get text() { return t('scans.stage.signaturesText') } },
  { name: 'research',      kept: 'research',  get title() { return t('scans.stage.title') }, get text() { return t('scans.stage.text') } },
  { name: 'authorization', kept: 'access',    get title() { return t('scans.stage.access') }, get text() { return t('scans.stage.accessText') } },
]

const SKIP_REASON: Record<string, MessageKey> = {
  no_accounts:         'scans.stage.accessNoAccounts',
  no_requests:         'scans.stage.accessNoRequests',
  runtime_unavailable: 'scans.stage.accessUnavailable',
}

/**
 * Why a scan has no research, or half of it, in words; null when it is whole.
 */
export function researchNote(summary: Pick<ScanRecord, 'summary'>['summary']): string | null {
  const kept = summary?.research as { status?: string; reason?: string } | undefined

  if (!kept || kept.status === 'done') {
    return null
  }

  return t((kept.status === 'failed' ? 'scans.stage.failed' : `scans.stage.${kept.reason === 'agent' || kept.reason === 'model_off' ? kept.reason : 'no_model'}`) as MessageKey)
}

/**
 * What a finished stage did, in numbers, where it kept any.
 */
function outcome(name: string, summary: ScanRecord['summary'], progress: Progress): string | null {
  const crawled = (summary?.crawler as { pages_crawled?: number } | undefined)?.pages_crawled ?? progress.crawler?.total
  const ran = summary?.signature as { signatures?: number; skipped?: number } | undefined
  const checks = ran?.signatures === undefined ? progress.signature?.total : ran.signatures - (ran.skipped ?? 0)

  if ((summary?.crawler as { session_unsure?: boolean } | undefined)?.session_unsure && name === 'crawler') {
    return t('scans.stage.sessionUnsure')
  }

  if (name === 'crawler' && crawled !== undefined) {
    return tn('scans.stage.read', crawled)
  }

  if (name === 'signature' && checks !== undefined) {
    const skipped = ran?.skipped ?? 0

    return ran?.signatures !== undefined && skipped > 0
      ? tn('scans.stage.ranPart', ran.signatures, { done: checks })
      : tn('scans.stage.ran', checks)
  }

  if (name === 'research') {
    const r = summary?.research as { confirmed?: number; tentative?: number; confirmed_by_severity?: Record<string, number> } | undefined

    if (r?.confirmed !== undefined) {
      const bySev = r.confirmed_by_severity ?? {}
      const parts = Object.entries(bySev).map(([sev, count]) => `${count} ${sev}`).join(', ')

      const proven = parts ? `${r.confirmed} confirmed (${parts})` : tn('scans.stage.confirmed', r.confirmed)

      return r.tentative ? `${proven}, ${tn('scans.stage.tentative', r.tentative)}` : proven
    }
  }

  return null
}

/**
 * Why the signature stage ran fewer checks than it has, where it did: a
 * blind out-of-band check (SSRF, XXE) waits on a callback address, so it
 * is left out until one is set. Shown as a tooltip beside the count.
 */
function signatureHint(summary: ScanRecord['summary']): string | null {
  const ran = summary?.signature as { signatures?: number; skipped?: number; skip_reasons?: Record<string, number> } | undefined
  const skipped = ran?.skipped ?? 0
  const named = Object.keys(ran?.skip_reasons ?? {})

  if (named.length && (named.length > 1 || named[0] !== 'callback_unconfigured')) {
    return tn('scans.stage.skippedMany', skipped)
  }

  return ran?.signatures !== undefined && skipped > 0
    ? tn('scans.stage.skippedBlind', skipped)
    : null
}

/**
 * Where the last check that reported is in the list, -1 for none.
 */
function latest(checks: BuiltIn[], progress: Progress): number {
  return checks.reduce((found, name, index) => (progress[name] ? index : found), -1)
}

/**
 * How far the built-in checks are, as one stage. The checks run in order,
 * so the last one that reported is the one at work.
 */
function checksProgress(checks: BuiltIn[], progress: Progress): Progress[string] | undefined {
  const at = latest(checks, progress)

  if (at < 0) {
    return undefined
  }

  const { done, total } = progress[checks[at]!]!

  return { done: at + (total ? Math.min(1, done / total) : 0), total: checks.length }
}

/**
 * What the built-in checks are doing or did, with the ones that ran in
 * the hint.
 */
function checksSaid(checks: BuiltIn[], summary: ScanRecord['summary'], progress: Progress, running: boolean): { text: string; hint?: string } {
  const total = checks.length

  if (running) {
    const at = latest(checks, progress)

    return { text: at < 0 ? t('scans.stage.checksText') : t('scans.stage.checksRunning', { name: checkTitle(checks[at]!), at: at + 1, total }) }
  }

  const ran = checks.filter((name) => summary?.[name] || progress[name])

  return {
    text: ran.length === total ? t('scans.stage.checksDone', { total }) : t('scans.stage.checksPart', { done: ran.length, total }),
    hint: ran.length ? t('scans.stage.checksHint', { names: ran.map(checkTitle).join(', ') }) : undefined,
  }
}

export function scanStages(scan: Pick<ScanRecord, 'status' | 'engines' | 'config' | 'summary'>, reported: Progress): ScanStage[] {
  const checks = BUILT_IN.filter((name) => scan.engines.includes(name))
  const together = checksProgress(checks, reported)
  const progress: Progress = together ? { ...reported, [CHECKS]: together } : reported
  const planned = STAGES.filter(({ name }) => (name === 'authorization' ? scan.config?.access?.enabled !== false : name === CHECKS ? checks.length > 0 : scan.engines.includes(name)))
  const live = ['QUEUED', 'RUNNING', 'PAUSED'].includes(scan.status)
  let reached = false

  return planned.map(({ name, kept, title, text }) => {
    const seen = progress[name]
    const share = seen?.total ? Math.min(1, seen.done / seen.total) : 0
    const stage = (state: ScanStage['state'], said = text): ScanStage => ({ name, title, text: said, state, share })

    if (reached) {
      return stage(live ? 'waiting' : 'skipped')
    }

    const later = planned.slice(planned.findIndex((item) => item.name === name) + 1).some((item) => progress[item.name])

    const note = name === 'research' ? researchNote(scan.summary) : null

    if (note !== null) {
      return stage('skipped', note)
    }

    if (name === 'authorization' && scan.summary?.access?.status === 'stopped') {
      return stage('stopped', t('scans.stage.accessStopped'))
    }

    const finished = name === CHECKS ? checks.every((check) => scan.summary?.[check]) : scan.summary?.[kept]

    if (finished || (live && (later || share === 1))) {
      if (name === CHECKS) {
        const { text: said, hint } = checksSaid(checks, scan.summary, progress, false)

        return { ...stage('done', said), hint }
      }

      const done = stage('done', outcome(name, scan.summary, progress) ?? text)
      const hint = name === 'signature' ? signatureHint(scan.summary) : null

      return hint ? { ...done, hint } : done
    }

    if (scan.status === 'COMPLETED') {
      const accessHint = scan.summary?.coverage?.reasons?.includes('access_not_reported') ? t('scans.stage.accessNoResult') : t('scans.stage.accessNeeds')
      const reason = SKIP_REASON[String(scan.summary?.access_skipped ?? '')]
      const why = name === CHECKS ? checksSaid(checks, scan.summary, progress, false).text : name === 'authorization' ? (reason ? t(reason) : accessHint) : text

      return stage('skipped', why)
    }

    reached = true

    if (scan.status === 'QUEUED') {
      return stage('waiting')
    }

    const said = !seen?.total ? text
      : name === CHECKS ? checksSaid(checks, scan.summary, progress, true).text
      : name === 'signature' ? tn('scans.stage.ranSoFar', seen.total, { done: seen.done })
      : name === 'research' && seen.done ? t('scans.stage.progress', { done: seen.done, total: seen.total }) : text

    return live ? stage('running', said) : stage('stopped')
  })
}
