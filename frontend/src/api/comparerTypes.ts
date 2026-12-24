/**
 * Comparison shapes, as returned by `/comparisons`
 * (`docs/guides/comparer.md`). The backend stores which flows are compared and
 * how; the diff itself is computed in the interface.
 */

export type ComparerPart = 'request' | 'response'

export type ComparerView = 'split' | 'unified' | 'bytes'

export interface ComparisonOptions {
  part:              ComparerPart
  view:              ComparerView
  body_only:         boolean
  pretty:            boolean
  ignore_whitespace: boolean
  collapse:          boolean
  ignored_headers:   string[]
}

export interface ComparisonFlow {
  id:            number
  method:        string
  scheme:        string
  host:          string
  port:          number
  path:          string
  status_code:   number | null
  request_size:  number
  response_size: number
  captured_at:   string | null
  missing:       boolean
}

export interface Comparison {
  id:            number
  title:         string | null
  saved:         boolean
  pinned:        boolean
  left_flow_id:  number | null
  right_flow_id: number | null
  left:          ComparisonFlow | null
  right:         ComparisonFlow | null
  options:       ComparisonOptions
  note:          string | null
  actor:         string
  created_at:    string | null
  updated_at:    string | null
}

export interface WorkingUpdate {
  left_flow_id?:  number | null
  right_flow_id?: number | null
  options?:       Partial<ComparisonOptions>
}

export interface ComparisonCreate {
  title:          string
  left_flow_id?:  number | null
  right_flow_id?: number | null
  options?:       Partial<ComparisonOptions>
  note?:          string | null
  pinned?:        boolean
}

export interface ComparisonUpdate extends WorkingUpdate {
  title?:  string
  note?:   string | null
  pinned?: boolean
}

export interface ComparisonEvent {
  action?:     string
  comparison?: { id: number; saved: boolean }
  id?:         number
  saved?:      boolean
}
