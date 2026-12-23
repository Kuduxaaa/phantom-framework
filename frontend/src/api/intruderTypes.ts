/**
 * Intruder attack shapes, as served by `/vaults/{id}/attacks`
 * (`docs/guides/intruder.md`).
 */

import type { FlowDetail, MessageBody } from './types'

export type AttackStrategy = 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
export type AttackStatus = 'draft' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'

export type PayloadSource =
  | { kind: 'collection'; collection_id: number }
  | { kind: 'list'; values: string[] }
  | { kind: 'numbers'; start: number; stop: number; step: number; format: string }
  | { kind: 'null'; count: number }

export type ProcessingStep =
  | { op: 'prefix' | 'suffix'; value: string }
  | { op: 'replace'; find: string; replace: string; regex: boolean }
  | { op: 'url_encode'; all: boolean }
  | { op: 'url_decode' | 'base64_encode' | 'base64_decode' | 'hex_encode' | 'hex_decode' }
  | { op: 'case'; mode: 'upper' | 'lower' }
  | { op: 'hash'; algorithm: 'md5' | 'sha1' | 'sha256' | 'sha512' }

export interface PayloadSet {
  position?:  string | null
  source:     PayloadSource
  processing: ProcessingStep[]
}

export type AttackMatcher =
  | { kind: 'status'; id?: string | null; values: number[]; negate?: boolean }
  | { kind: 'length'; id?: string | null; min?: number | null; max?: number | null; negate?: boolean }
  | { kind: 'text'; id?: string | null; part: 'headers' | 'body' | 'any'; mode: 'literal' | 'regex'; value: string; case_sensitive: boolean; negate?: boolean }
  | { kind: 'time'; id?: string | null; above_ms: number; negate?: boolean }

export interface AttackOptions {
  concurrency:           number
  rate:                  number
  jitter_ms:             number
  timeout:               number
  retries:               number
  follow_redirects:      boolean
  update_content_length: boolean
  auth_failures?:        number
  session_profile_id?:   number | null
  baseline?:             boolean
}

export interface AttackPosition {
  name:       string
  start:      number
  end:        number
  char_start: number
  char_end:   number
  base:       string
}

export interface AttackSummary {
  id:             number
  vault_id:       number
  name:           string
  status:         AttackStatus
  actor:          'user' | 'agent'
  strategy:       AttackStrategy
  source_flow_id: number | null
  scheme:         string
  host:           string
  port:           number
  total:          number
  sent:           number
  errors:         number
  matched:        number
  next_index:     number
  rate:           number | null
  active:         boolean
  error:          string | null
  started_at:     string | null
  finished_at:    string | null
  created_at:     string | null
  updated_at:     string | null
}

export interface Attack extends AttackSummary {
  template:     string
  positions:    AttackPosition[]
  payload_sets: PayloadSet[]
  matchers:     AttackMatcher[]
  options:      AttackOptions
}

export interface AttackCreate {
  name?:         string
  flow_id?:      number
  scheme?:       'http' | 'https'
  host?:         string
  port?:         number
  template?:     string
  auto_mark?:    boolean
  strategy?:     AttackStrategy
  payload_sets?: PayloadSet[]
  matchers?:     AttackMatcher[]
  options?:      Partial<AttackOptions>
}

export type AttackUpdate = Omit<AttackCreate, 'flow_id' | 'auto_mark'>

export interface PositionSuggestion {
  kind:  'path' | 'query' | 'form' | 'json' | 'cookie'
  key:   string
  start: number
  end:   number
  value: string
}

export interface PositionsPreview {
  text:        string
  positions:   AttackPosition[]
  suggestions: PositionSuggestion[]
  auto:        string
}

export interface AttackEstimate {
  total:     number
  strategy:  AttackStrategy
  positions: { name: string; base: string; set: string | null; count: number }[]
  sets:      { key: string; kind: PayloadSource['kind']; count: number; steps: string[]; collection_id: number | null; collection_name: string | null }[]
  warnings:  string[]
  problems:  string[]
  can_start: boolean
  baseline:  boolean
  seconds:   number
  quota:     { max_requests: number; max_rate: number | null; agent: boolean }
}

export interface ResultPayload {
  position: string
  value:    string
  captured: boolean
}

export interface AttackResult {
  index:       number
  payloads:    ResultPayload[]
  method:      string
  url:         string
  status_code: number | null
  length:      number
  duration_ms: number | null
  matched:     string[]
  error:       string | null
  sent:        boolean
  attempts:    number
}

export interface AttackResultDetail extends AttackResult {
  request_headers:    [string, string][]
  request_body:       MessageBody | null
  request_size:       number
  request_truncated:  boolean
  response_headers:   [string, string][]
  response_body:      MessageBody | null
  response_truncated: boolean
  mime_type:          string | null
  observed_at:        string | null
}

export interface ResultPage {
  attack_id:   number
  items:       AttackResult[]
  original:    AttackResult | null
  next_cursor: string | null
}

export type ResultSort = 'index' | 'status' | 'length' | 'time' | 'distance'

export interface ResultQuery {
  after?:   string
  sort?:    ResultSort
  order?:   'asc' | 'desc'
  limit?:   number
  status?:  number[]
  matched?: boolean
  error?:   boolean
  search?:  string
}

export interface IntruderSettings {
  agents: 'allowed' | 'preview'
}

export type SavedResultFlow = FlowDetail
