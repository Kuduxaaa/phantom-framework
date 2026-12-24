/**
 * Bug bounty accounts, programs and scope snapshots
 * (`docs/guides/programs.md`).
 */

export type BountyProvider = 'hackerone' | 'bugcrowd'

export type AccountStatus = 'connected' | 'auth_failed' | 'forbidden' | 'unavailable' | 'unknown' | 'token_expired' | 'token_revoked' | 'api_disabled' | 'unverified' | 'no_scope'

export interface BountyAccount {
  id:             number
  provider:       BountyProvider
  label:          string
  username:       string
  status:         AccountStatus
  status_message: string | null
  synced_at:      string | null
  program_count:  number
}

export interface AccountInput {
  provider: BountyProvider
  label:    string
  username: string
  token:    string
}

export interface SyncResult {
  account:  BountyAccount
  added:    number
  updated:  number
  unlisted: number
}

export interface BountyProgram {
  id:               number
  account_id:       number
  provider:         BountyProvider | 'manual'
  handle:           string
  name:             string
  url:              string
  visibility:       'public' | 'private' | 'invited' | 'unknown'
  submissions:      'open' | 'paused' | 'closed' | 'unknown'
  offers_bounties:  boolean | null
  currency:         string | null
  listed:           boolean
  vault_id:         number | null
  scope_fetched_at: string | null
  scope_items:      number
  pending_review:   boolean
  has_picture:      boolean
}

export interface ProgramPage {
  items: BountyProgram[]
  total: number
}

export interface DirectoryQuery {
  search?:   string
  bounties?: boolean
  vault?:    boolean
  submissions?: string
  limit?:    number
  offset?:   number
}

export interface BountyProgramDetail extends BountyProgram {
  policy: string | null
}

export interface ScopeItem {
  provider_id:  string
  asset_type:   string
  identifier:   string
  in_scope:     boolean
  bounty:       boolean | null
  instruction:  string | null
  max_severity: string | null
}

export interface ScopeSnapshot {
  id:         number
  program_id: number
  items:      ScopeItem[]
  widened:    boolean
  adopted_at: string | null
  fetched_at: string | null
}
