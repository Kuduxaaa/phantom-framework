/**
 * Agent approvals (`docs/guides/agent-approvals.md`).
 */

export type ApprovalMode = 'ask' | 'allowed'

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'used' | 'expired'

export interface TestingApproval {
  id:          number
  vault_id:    number
  operation:   'scan' | 'attack' | 'browser'
  host:        string
  detail:      string | null
  agent_id:    number | null
  agent_label: string | null
  status:      ApprovalStatus
  created_at:  string
  decided_at:  string | null
  used_at:     string | null
  expires_at:  string
}
