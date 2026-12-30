/**
 * The research stage of a scan (`docs/guides/scan-research.md`).
 */

import type { Approval, BridgeRefKind } from './bridgeTypes'
import type { Severity } from './types'

export type HypothesisState = 'open' | 'testing' | 'needs_input' | 'checking' | 'confirmed' | 'refuted' | 'inconclusive' | 'dropped'

export interface ResearchModel {
  provider_id:   number | null
  provider_name: string | null
  model:         string | null
  decided:       boolean
  ready:         boolean
  missing:       'no_model' | 'model_off' | null
}

export interface ResearchModelInput {
  provider_id:      number | null
  model?:           string | null
  confirm_sharing?: boolean
}

export interface ResearchRef {
  kind: BridgeRefKind
  id:   number
}

export interface ProofRequest {
  method:      string
  url:         string
  headers:     string | null
  body:        string | null
  status_code: number | null
  account?:      string | null
  account_name?: string | null
}

export interface ExpectCheck {
  type:     'word' | 'status' | 'regex' | 'size' | 'dsl' | 'callback'
  part:     'body' | 'header' | 'all' | null
  words:    string[]
  status:   number[]
  regex:    string[]
  size:     number[]
  dsl:      string[]
  callback: string | null
  negative: boolean
}

export interface Extractor {
  name:      string
  type:      'regex' | 'header' | 'json'
  regex:     string[]
  header:    string | null
  json_path: string[]
}

export interface ProofStep {
  request:    ProofRequest
  extractors: Extractor[]
}

export interface CheckResult {
  check: string
  held:  boolean[]
}

export interface Proof {
  request: ProofRequest
  expect:  ExpectCheck[]
  control: ProofRequest
  steps:   ProofStep[]
  matrix:  CheckResult[]
  caveats: string[]
}

export interface Hypothesis {
  id:         number
  statement:  string
  because:    string
  confirm_if: string
  refute_if:  string
  severity:   Severity
  priority:   number
  url:        string | null
  causes:     { hypothesis_id: number; relation: 'follows' | 'narrows' | 'alternative' }[]
  basis:      ResearchRef[]
  evidence:   ResearchRef[]
  state:      HypothesisState
  reason:     string | null
  question:   string | null
  answer:     string | null
  finding_id: number | null
  proof:      Proof | null
  created_at: string | null
}

export interface ResearchStep {
  id:               number
  hypothesis_id:    number | null
  kind:             'look' | 'send' | 'refused' | 'verdict' | 'repeat' | 'control' | 'check' | 'question' | 'answer' | 'note' | 'relay' | 'pick' | 'callback' | 'caveat' | 'setup'
  why:              string
  outcome:          string | null
  flow_id:          number | null
  request_method:   string | null
  request_url:      string | null
  request_excerpt:  string | null
  response_status:  number | null
  response_duration_ms: number | null
  response_excerpt: string | null
  created_at:       string | null
}

export interface ScanResearch {
  scan_id:      number
  live:         boolean
  objective:    string
  requests:     number
  max_requests: number
  tokens:       number
  max_tokens:   number
  hypotheses:   Hypothesis[]
  steps:        ResearchStep[]
  approvals:    Approval[]
}
