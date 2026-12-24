/**
 * Connections API types: personal access tokens, agents, the permission
 * model and the audit trail (`backend/app/schemas/connections.py`).
 *
 * A token's plaintext appears only in `TokenIssued`, returned by create
 * and rotate; it is never stored by the interface.
 */

export type Grants = Record<string, string[]>

export type TokenStatus = 'active' | 'expired' | 'revoked'

export type AgentStatus = 'disconnected' | 'connecting' | 'connected' | 'degraded' | 'expired' | 'revoked'

export type AuditOutcome = 'ok' | 'denied' | 'error'

export interface TokenRead {
  id:              number
  name:            string
  description:     string | null
  prefix:          string
  status:          TokenStatus
  grants:          Grants
  preset:          string | null
  created_at:      string | null
  expires_at:      string | null
  last_used_at:    string | null
  last_used_ip:    string | null
  revoked_at:      string | null
  revoked_reason:  string | null
  rotated_from_id: number | null
  agent_count:     number
}

export interface TokenIssued {
  token:     TokenRead
  plaintext: string
}

export interface TokenCreate {
  name:        string
  description: string | null
  grants:      Grants
  expires_at:  string | null
}

export type TokenUpdate = Partial<TokenCreate>

export interface AgentRead {
  id:                     string
  display_name:           string
  implementation:         string | null
  implementation_version: string | null
  connection_type:        string
  protocol_version:       string | null
  declared_capabilities:  Record<string, unknown>
  granted:                Grants
  status:                 AgentStatus
  token_id:               number
  token_name:             string
  token_prefix:           string
  token_expires_at:       string | null
  first_seen_at:          string | null
  last_seen_at:           string | null
  last_ip:                string | null
  open_streams:           number
  provider?:              ProviderBrief | null
}

/**
 * The model provider behind a provider agent.
 */
export interface ProviderBrief {
  id:    number
  kind:  string
  model: string | null
  mode:  'remote' | 'local'
}

export interface AuditRead {
  id:          number
  at:          string | null
  actor:       string
  agent_id:    string | null
  agent_name:  string | null
  token_id:    number | null
  transport:   string
  operation:   string
  resource:    string | null
  action:      string | null
  outcome:     AuditOutcome
  error_code:  string | null
  object_refs: Record<string, unknown> | null
}

export interface AuditPage {
  items:       AuditRead[]
  next_before: number | null
}

export interface AuditQuery {
  agent_id?: string
  token_id?: number
  outcome?:  AuditOutcome
  before?:   number
  limit?:    number
}

export interface Preset {
  key:         string
  label:       string
  description: string
  grants:      Grants
}

export interface PermissionModel {
  applicable:     Grants
  presets:        Preset[]
  default_preset: string
  hard_rules:     string[]
}

export interface ConnectionsStatus {
  auth_mode:         'token' | 'dev'
  dev_mode:          boolean
  mcp_paths:         string[]
  tokens_active:     number
  tokens_total:      number
  agents_total:      number
  agents_online:     number
  open_streams:      number
  audit_last_24h:    number
  approvals_pending: number
}

export interface AuditIntegrity {
  ok:            boolean
  seals:         number
  sealed_rows:   number
  unsealed_rows: number
  head_hash:     string
  anchor:        string
  broken:        { seal: number; from_id: number; to_id: number; reason: string } | null
}
