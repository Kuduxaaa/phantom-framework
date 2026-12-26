/**
 * A scan as the stages it goes through: what each does, and whether it is
 * done, running, waiting, was stopped or was left out. Read from the live
 * progress while the scan runs and from its saved summary afterwards.
 */

import type { ScanRecord } from '@/types'
import { t, type MessageKey } from '@/i18n'
import { counted } from './scanView'

export interface ScanStage {
  name:  string
  title: string
  text:  string
  hint?: string
  state: 'done' | 'running' | 'waiting' | 'stopped' | 'skipped'
  share: number
}

type Progress = Record<string, { done: number; total: number }>

const STAGES = [
  { name: 'crawler',       kept: 'crawler',   title: 'Crawling',       text: 'Maps pages, forms and parameters' },
  { name: 'reflection',    kept: 'reflection', title: 'Reflected input', text: 'Probes found parameters for reflected XSS' },
  { name: 'headers',       kept: 'headers',    title: 'Security headers', text: 'Reads the target for missing security headers and weak cookies' },
  { name: 'injection',     kept: 'injection',  title: 'Database injection', text: 'Tests found parameters for SQL injection by how answers differ' },
  { name: 'redirect',      kept: 'redirect',  title: 'Open redirect',   text: 'Tests found parameters for a redirect to an unrelated host' },
  { name: 'traversal',     kept: 'traversal', title: 'Path traversal',  text: 'Tests found parameters for reading a file outside the web root' },
  { name: 'ssti',          kept: 'ssti',      title: 'Template injection', text: 'Tests found parameters for a server-evaluated template expression' },
  { name: 'signature',     kept: 'signature', title: 'Signatures',     text: 'Runs selected signature checks' },
  { name: 'research',      kept: 'research',  get title() { return t('scans.stage.title') }, get text() { return t('scans.stage.text') } },
  { name: 'authorization', kept: 'access',    title: 'Access control', text: 'Repeats requests as your other accounts' },
]

const SKIP_REASON: Record<string, string> = {
  no_accounts: 'Add saved accounts to test it',
  no_requests: 'No captured requests to replay',
  runtime_unavailable: 'Access control is unavailable for this run',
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
    return 'The session changed nothing'
  }

  if (name === 'crawler' && crawled !== undefined) {
    return `${counted(crawled, 'address', 'addresses')} read`
  }

  if (name === 'signature' && checks !== undefined) {
    const skipped = ran?.skipped ?? 0

    return ran?.signatures !== undefined && skipped > 0
      ? `${checks.toLocaleString()} of ${counted(ran.signatures, 'check')} run`
      : `${counted(checks, 'check')} run`
  }

  return null
}

const NEEDS_SETUP = 'Needs saved accounts and requests'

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
    return `${counted(skipped, 'check')} skipped. See Setup for reasons.`
  }

  return ran?.signatures !== undefined && skipped > 0
    ? `${counted(skipped, 'blind out-of-band check')} skipped: set a callback address in Proxy › Callbacks to run ${skipped === 1 ? 'it' : 'them'}`
    : null
}

export function scanStages(scan: Pick<ScanRecord, 'status' | 'engines' | 'config' | 'summary'>, progress: Progress): ScanStage[] {
  const planned = STAGES.filter((stage) => (stage.name === 'authorization' ? scan.config?.access?.enabled !== false : scan.engines.includes(stage.name)))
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
      return stage('stopped', 'Access control stopped early')
    }

    if (scan.summary?.[kept] || (live && (later || share === 1))) {
      const done = stage('done', outcome(name, scan.summary, progress) ?? text)
      const hint = name === 'signature' ? signatureHint(scan.summary) : null

      return hint ? { ...done, hint } : done
    }

    if (scan.status === 'COMPLETED') {
      const accessHint = scan.summary?.coverage?.reasons?.includes('access_not_reported') ? 'No result reported' : NEEDS_SETUP
      const why = name === 'authorization' ? (SKIP_REASON[String(scan.summary?.access_skipped ?? '')] ?? accessHint) : text

      return stage('skipped', why)
    }

    reached = true

    if (scan.status === 'QUEUED') {
      return stage('waiting')
    }

    const said = !seen?.total ? text
      : name === 'signature' ? `${seen.done} of ${counted(seen.total, 'check')}`
      : name === 'research' && seen.done ? t('scans.stage.progress', { done: seen.done, total: seen.total }) : text

    return live ? stage('running', said) : stage('stopped')
  })
}
