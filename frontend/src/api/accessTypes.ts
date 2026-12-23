/**
 * Access check shapes, as returned by `/vaults/{id}/access-checks`
 * (`docs/guides/access-check.md`). A check sends chosen requests as every
 * saved account and signed out, and a row's cells say what each account
 * got compared with the owner's answer.
 */

export type AccountKey = string

export type Verdict = 'waiting' | 'owner' | 'same' | 'different' | 'refused' | 'failed'

export type RowState = 'waiting' | 'exposed' | 'open' | 'generic' | 'unclear' | 'protected' | 'public' | 'expected'

export type CheckStatus = 'running' | 'completed' | 'cancelled' | 'stopped' | 'failed'

export type RowChange = 'fixed' | 'new' | 'still' | null

export interface AccessAccount {
  key:        AccountKey
  profile_id: number | null
  name:       string
  role:       string | null
  warning:    'signed_out' | 'no_sign_in' | 'got_everything' | null
}

export interface AccessOptions {
  unsafe:  boolean
  rate:    number
  owner:   AccountKey | null
  trusted: AccountKey[]
}

export interface AccessCell {
  verdict:     Verdict
  reason:      string | null
  status:      number | null
  size:        number | null
  similarity:  number | null
  duration_ms: number | null
  flow_id:     number | null
  error:       string | null
  was:         Verdict | null
}

export interface AccessRowFacts {
  specific?:   boolean
  personal?:   boolean
  signed_in?:  boolean
  object_ref?: boolean
  admin?:      boolean
  url_token?:  boolean
  unsafe?:     boolean
}

export interface AccessRow {
  id:               number
  position:         number
  flow_id:          number
  baseline_flow_id: number | null
  method:           string
  scheme:           string
  host:             string
  port:             number
  path:             string
  query:            string | null
  pattern:          string
  status_code:      number | null
  size:             number | null
  owner:            AccountKey | null
  facts:            AccessRowFacts
  cells:            Record<AccountKey, AccessCell>
  state:            RowState
  score:            number
  note:             string | null
  change:           RowChange
  finding_id:       number | null
}

export interface AccessCheckSummary {
  id:          number
  vault_id:    number
  previous_id: number | null
  name:        string
  status:      CheckStatus
  actor:       'user' | 'agent'
  accounts:    AccessAccount[]
  options:     AccessOptions
  skipped:     Record<string, number>
  counts:      Record<string, number>
  total:       number
  sent:        number
  error:       string | null
  created_at:  string | null
  finished_at: string | null
}

export interface AccessCheck extends AccessCheckSummary {
  rows: AccessRow[]
}

export interface AccessPreview {
  requests:     number
  changing:     number
  capped:       boolean
  hosts:        string[]
  out_of_scope: string[]
  skipped:      Record<string, number>
  owners:       Record<string, number>
  unknown:      number
  label:        string
}

export interface AccessSelection {
  flow_ids: number[]
  unsafe?:  boolean
}

export interface AccessCheckCreate extends AccessSelection {
  name?:        string | null
  profile_ids?: number[] | null
  owner?:       AccountKey | null
  trusted?:     AccountKey[]
  rate?:        number
}

export interface AccessCheckUpdate {
  name?:    string | null
  owner?:   AccountKey | null
  trusted?: AccountKey[] | null
}

export interface AccessFinding {
  finding_id: number
  title:      string
  row:        AccessRow
}

export interface AccessExpectation {
  id:         number
  method:     string
  host:       string
  pattern:    string
  created_at: string | null
}
