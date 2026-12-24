/**
 * A scan as the stages it goes through: what each does, and whether it is
 * done, running, waiting, was stopped or was left out. Read from the live
 * progress while the scan runs and from its saved summary afterwards.
 */

import type { ScanRecord } from '@/types'
import { counted } from './scanView'

export interface ScanStage {
  name:  string
  title: string
  text:  string
  state: 'done' | 'running' | 'waiting' | 'stopped' | 'skipped'
  share: number
}

type Progress = Record<string, { done: number; total: number }>

const STAGES = [
  { name: 'crawler',       kept: 'crawler',   title: 'Crawling',       text: 'Maps pages, forms and parameters' },
  { name: 'signature',     kept: 'signature', title: 'Signatures',     text: 'Sends test requests to every input' },
  { name: 'authorization', kept: 'access',    title: 'Access control', text: 'Repeats requests as your other accounts' },
]

const SKIP_REASON: Record<string, string> = {
  no_accounts: 'No saved accounts yet — add accounts to test authorization across users',
  no_requests: 'No captured requests for this target to replay',
}

const NEEDS_SETUP = 'Needs saved accounts and captured requests'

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

    if (scan.summary?.[kept] || (live && (later || share === 1))) {
      return stage('done')
    }

    if (scan.status === 'COMPLETED') {
      const why = name === 'authorization' ? (SKIP_REASON[String(scan.summary?.access_skipped ?? '')] ?? NEEDS_SETUP) : text

      return stage('skipped', why)
    }

    reached = true

    if (scan.status === 'QUEUED') {
      return stage('waiting')
    }

    return live ? stage('running', seen?.total && name === 'signature' ? `${seen.done} of ${counted(seen.total, 'check')}` : text) : stage('stopped')
  })
}
