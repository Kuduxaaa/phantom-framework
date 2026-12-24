/**
 * Types for capture filters, body limits, retention and storage
 * statistics (`docs/guides/proxy/capture.md`).
 */

export type CaptureRuleField = 'host' | 'method' | 'path' | 'extension' | 'mime'

export type CaptureRuleOperator = 'equals' | 'contains' | 'starts_with' | 'ends_with' | 'wildcard' | 'regex' | 'one_of'

export interface CaptureRule {
  id:       string | null
  enabled:  boolean
  action:   'include' | 'exclude'
  field:    CaptureRuleField
  operator: CaptureRuleOperator
  value:    string
  negate:   boolean
  note?:    string | null
}

export interface CaptureCounters {
  skipped:            number
  skipped_by_reason:  Record<string, number>
  dropped:            number
  buffered_bytes:     number
  budget_truncations: number
  ws_dropped_frames?: number
}

export interface CaptureSettings {
  in_scope_only:          boolean
  exclude_static:         boolean
  rules:                  CaptureRule[]
  max_body_bytes:         number
  memory_budget_bytes:    number
  default_max_body_bytes: number
  ws_max_frames:          number
  ws_max_bytes:           number
  static_preset:          { extensions: string[]; mime_types: string[]; mime_prefixes: string[] }
  counters:               CaptureCounters
}

export interface CaptureSettingsInput {
  in_scope_only:       boolean
  exclude_static:      boolean
  rules:               CaptureRule[]
  max_body_bytes:      number | null
  memory_budget_bytes: number | null
  ws_max_frames?:      number | null
  ws_max_bytes?:       number | null
}

export interface RetentionLimits {
  max_flows:         number | null
  max_body_bytes:    number | null
  max_age_days:      number | null
  include_annotated: boolean
}

export interface RetentionPolicy extends RetentionLimits {
  enabled:          boolean
  interval_minutes: number
}

export interface RetentionRun {
  at:      string
  deleted: number
  bytes:   number
  error:   string | null
}

export interface RetentionSettings {
  policy:   RetentionPolicy
  last_run: RetentionRun | null
}

export interface PruneResult {
  dry_run:         boolean
  deleted:         number
  bytes:           number
  by_reason:       Record<string, number>
  annotated_kept:  number
  remaining_flows: number
  remaining_bytes: number
  limits:          RetentionLimits
}

export interface FlowStats {
  flows:               number
  body_bytes:          number
  request_body_bytes:  number
  response_body_bytes: number
  oldest_at:           string | null
  newest_at:           string | null
  by_source:           Record<string, number>
  annotated:           number
  skipped_by_filter:   number
  skipped_by_reason:   Record<string, number>
  frame_bytes?:        number
  websocket_sessions?: number
}

export interface BodyStoreStats {
  bodies:     number
  bytes:      number
  references: number
  orphans:    number
}

export interface BodyStoreVerify {
  checked:         number
  broken:          string[]
  orphans_removed: number
}
