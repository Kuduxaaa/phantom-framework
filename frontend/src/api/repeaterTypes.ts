/**
 * Persistent Repeater shapes, as returned by `/vaults/{id}/repeater`
 * (`docs/guides/repeater.md`).
 */

import type { FlowDetail } from './proxyTypes'

export type SendStatus = 'completed' | 'failed' | 'cancelled'

export interface TabSettings {
  follow_redirects:      boolean
  timeout:               number
  update_content_length: boolean
}

export interface SendSummary {
  id:            number
  tab_id:        number
  flow_id:       number | null
  status:        SendStatus
  actor:         string
  method:        string
  url:           string
  status_code:   number | null
  response_size: number | null
  duration_ms:   number
  error:         string | null
  note:          string | null
  sent_at:       string
  changes?:      string[] | null
}

export interface SendRead extends SendSummary {
  raw:     string
  scheme:  string
  host:    string | null
  port:    number | null
  options: TabSettings
}

export interface SendPage {
  tab_id:         number
  items:          SendSummary[]
  next_before_id: number | null
}

export interface TabSummary {
  id:             number
  vault_id:       number
  name:           string | null
  position:       number
  closed_at:      string | null
  source_flow_id: number | null
  actor:          string
  scheme:         string
  host:           string | null
  port:           number | null
  request_line:   string
  note:           string | null
  session_profile_id?: number | null
  sending:        boolean
  send_count:     number
  last_send:      SendSummary | null
  created_at:     string | null
  updated_at:     string | null
}

export interface TabRead extends TabSummary {
  raw:      string
  settings: TabSettings
}

export interface TabCreate {
  name?:     string | null
  flow_id?:  number
  raw?:      string
  scheme?:   string
  host?:     string | null
  port?:     number | null
  settings?: Partial<TabSettings>
  note?:     string | null
}

export interface TabUpdate {
  name?:     string | null
  raw?:      string
  scheme?:   string
  host?:     string | null
  port?:     number | null
  settings?: Partial<TabSettings>
  note?:     string | null
  position?: number
  session_profile_id?: number | null
}

export interface SendResult {
  send: SendRead
  flow: FlowDetail | null
  tab:  TabSummary
}

export interface CancelResult {
  tab_id:    number
  cancelled: boolean
}

export interface RepeaterEvent {
  action:         string
  tab?:           TabSummary | { id: number; vault_id: number }
  ids?:           number[]
  dropped?:       number[]
  send?:          SendSummary
  send_id?:       number
  source_tab_id?: number
}
