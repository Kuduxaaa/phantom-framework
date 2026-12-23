/**
 * Payload library types, mirroring `backend/app/schemas/payloads/`
 * (reference: `docs/guides/payloads.md`).
 */

export type PayloadScope = 'vault' | 'global'
export type PayloadActor = 'user' | 'agent'
export type PayloadSourceKind = 'manual' | 'clipboard' | 'import' | 'flow'
export type PayloadFlowPart = 'request' | 'response' | 'url' | 'request_headers' | 'request_body' | 'response_headers' | 'response_body'
export type PayloadFormat = 'txt' | 'csv' | 'json'
export type PayloadSeparator = 'newline' | 'comma' | 'semicolon' | 'tab' | 'null' | 'custom'
export type DuplicateTarget = 'same' | 'vault' | 'global'

export interface PayloadCollection {
  id:          number
  uid:         string
  vault_id:    number | null
  scope:       PayloadScope
  name:        string
  description: string | null
  category:    string | null
  tags:        string[]
  origin:      string
  source_ref:  string | null
  actor:       PayloadActor
  builtin:     boolean
  read_only:   boolean
  item_count:  number
  total_bytes: number
  archived:    boolean
  archived_at: string | null
  created_at:  string
  updated_at:  string | null
}

export interface PayloadCollectionInput {
  name?:        string
  description?: string | null
  category?:    string | null
  tags?:        string[]
}

export interface PayloadSource {
  kind:     PayloadSourceKind
  ref:      string | null
  vault_id: number | null
  flow_id:  number | null
  part:     PayloadFlowPart | null
}

export interface PayloadItem {
  id:            number
  collection_id: number
  position:      number
  value:         string
  size:          number
  source:        PayloadSource
  actor:         PayloadActor
  created_at:    string
  updated_at:    string | null
}

export interface PayloadItemPage {
  collection_id: number
  item_count:    number
  start:         number
  items:         PayloadItem[]
  next_cursor:   string | null
}

export interface PayloadAppendInput {
  text?:      string
  items?:     string[]
  before_id?: number
  source?:    { kind: 'manual' | 'clipboard' | 'flow'; id?: number; part?: PayloadFlowPart }
}

export interface PayloadItemChange {
  affected:   number
  collection: PayloadCollection
}

export interface PayloadSelection {
  ids?:    number[]
  ranges?: { start: number; end: number }[]
  all?:    boolean
}

export interface PayloadNormalizeInput {
  trim?:       boolean
  drop_empty?: boolean
  dedupe?:     boolean
  selection?:  PayloadSelection
}

export interface PayloadImportRequest {
  content?:        string | null
  content_base64?: string | null
  format:          PayloadFormat
  separator:       PayloadSeparator
  delimiter?:      string | null
  encoding:        string
  csv_column?:     number | string | null
  csv_header?:     boolean
  trim:            boolean
  drop_empty:      boolean
  dedupe:          boolean
  origin:          'file' | 'clipboard' | 'manual'
  filename?:       string | null
}

export interface PayloadImportPreview {
  format:              PayloadFormat
  encoding:            string
  bytes:               number
  parsed:              number
  count:               number
  empties:             number
  duplicates:          number
  existing_duplicates: number
  trimmed:             number
  too_long:            number
  first_too_long:      number | null
  items:               string[]
  truncated:           boolean
  fits:                boolean
  item_limit:          number
}

export interface PayloadImportResult {
  imported:           number
  skipped_empty:      number
  skipped_duplicates: number
  replaced:           number
  encoding:           string
  collection:         PayloadCollection
}

export interface PayloadCategories {
  suggested: string[]
  in_use:    string[]
}
