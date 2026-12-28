/**
 * Autopilot shapes, as returned by `/autopilot-runs`
 * (`docs/guides/autopilot.md`): one whole assessment run from a goal to
 * a report, driven by a scan of its own.
 */

export type AutopilotStatus = 'running' | 'paused' | 'completed' | 'stopped' | 'failed'

export type AutopilotStage = 'scan' | 'verify' | 'report' | 'done'

export interface AutopilotTimelineEntry {
  ts:      string
  stage:   AutopilotStage
  message: string
}

export interface AutopilotSummary {
  findings_total:     number
  findings_proven:    number
  findings_tentative: number
  checks_skipped:     string[]
}

export interface AutopilotRun {
  id:                number
  target_id:         number
  target_identifier: string | null
  scan_id:           number | null
  report_id:         number | null
  goal:              string | null
  goal_applied:      boolean
  unattended:        boolean
  status:            AutopilotStatus
  stage:             AutopilotStage
  actor:             'user' | 'agent'
  timeline:          AutopilotTimelineEntry[]
  summary:           AutopilotSummary
  error:             string | null
  started_at:        string | null
  finished_at:       string | null
  created_at:        string
}
