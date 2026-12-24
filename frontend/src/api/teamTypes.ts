/**
 * Agents that work together (`docs/agents/team.md`).
 */

import type { Approval } from './bridgeTypes'

export type Duty = 'coordinator' | 'researcher' | 'verifier' | 'reporter'

export type TeamStatus = 'waiting' | 'running' | 'completed' | 'stopped' | 'failed'

export interface TeamAgentInput {
  name:        string
  duty:        Duty
  about:       string
  prompt:      string
  icon:        string
  skills:      string[]
  access:      'read' | 'test'
  provider_id: number | null
  model:       string | null
  enabled:     boolean
}

export interface TeamAgent extends TeamAgentInput {
  id:  number
  key: string | null
}

export interface TeamRunInput {
  goal:            string
  provider_id:     number
  model:           string | null
  agents:          number[]
  unattended:      boolean
  token_limit:     number | null
  confirm_sharing: boolean
}

export interface TeamStep {
  id:              number
  agent_id:        number | null
  agent_name:      string
  duty:            Duty
  icon:            string
  kind:            'plan' | 'research' | 'answer' | 'review' | 'verify' | 'report'
  title:           string
  status:          TeamStatus
  conversation_id: number | null
  result:          string | null
  error:           string | null
  tokens:          number
  calls:           number
  doing:           string | null
  started_at:      string | null
  finished_at:     string | null
}

export interface TeamRef {
  kind: string
  id:   number
}

export interface TeamClaim {
  id:               number
  step_id:          number
  title:            string
  detail:           string
  severity:         'critical' | 'high' | 'medium' | 'low' | 'info'
  steps:            string
  url:              string | null
  evidence:         TeamRef[]
  state:            'open' | 'confirmed' | 'refuted' | 'inconclusive'
  reason:           string | null
  verdict_evidence: TeamRef[]
  verified_by:      number | null
  finding_id:       number | null
}

export interface TeamMessage {
  id:         number
  step_id:    number | null
  sender:     string
  recipient:  string
  text:       string
  created_at: string
}

export interface TeamRunSummary {
  id:          number
  goal:        string
  status:      TeamStatus
  phase:       'plan' | 'research' | 'verify' | 'report' | 'done'
  confirmed:   number
  error:       string | null
  created_at:  string
  finished_at: string | null
}

export interface TeamRun extends TeamRunSummary {
  agents:      number[]
  unattended:  boolean
  token_limit: number | null
  tokens:      number
  report:      string | null
  steps:       TeamStep[]
  claims:      TeamClaim[]
  messages:    TeamMessage[]
  approvals:   Approval[]
}
