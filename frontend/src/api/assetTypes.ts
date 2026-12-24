/**
 * The asset inventory, as returned by `/assets`
 * (`docs/guides/assets.md`).
 */

export type AssetType =
  | 'domain' | 'subdomain' | 'ip' | 'service' | 'endpoint' | 'parameter' | 'api' | 'technology'
  | 'certificate' | 'websocket' | 'email' | 'repository' | 'cloud_resource'

export type AssetReview = 'discovered' | 'accepted' | 'ignored'

export type AssetScope = 'in' | 'out' | 'unknown'

export type AssetSort = 'last_seen' | 'first_seen' | 'value' | 'confidence' | 'observations'

export interface AssetSource {
  count:      number
  confidence: number
  last_seen:  string | null
}

export interface AssetSummary {
  id:                number
  type:              AssetType
  key:               string
  value:             string
  host:              string | null
  review:            AssetReview
  scope:             AssetScope
  active:            boolean
  confidence:        number
  observation_count: number
  first_seen_at:     string
  last_seen_at:      string
  reviewed_at:       string | null
  origin:            string
  actor:             string
  sources:           Record<string, AssetSource>
  attributes:        Record<string, unknown>
  custom_fields:     Record<string, string>
  finding_count:     number
  bookmarked:        boolean
  tag_ids:           number[]
  has_note:          boolean
}

export interface AssetPage {
  items:       AssetSummary[]
  total:       number
  next_cursor: string | null
}

export interface AssetCounts {
  total:          number
  by_type:        Record<string, number>
  by_review:      Record<string, number>
  by_scope:       Record<string, number>
  inactive:       number
  pending_flows:  number
  flow_watermark: number
  synced_at:      string | null
  rebuilt_at:     string | null
}

export interface AssetObservation {
  id:          number
  source_kind: string
  source_ref:  string
  source_id:   number | null
  observed_at: string
  confidence:  number
  details:     Record<string, unknown>
  exists:      boolean | null
}

export interface AssetRelation {
  id:                number
  relation:          string
  direction:         string
  peer:              { kind: string; id: number; label: string; type: string | null; missing: boolean }
  origin:            string
  sources:           Record<string, number>
  confidence:        number
  observation_count: number
  first_seen_at:     string
  last_seen_at:      string
  details:           Record<string, unknown>
}

export interface AssetEvent {
  id:         number
  kind:       string
  actor:      string
  details:    Record<string, unknown>
  created_at: string | null
}

export interface AssetDetail extends AssetSummary, Partial<AssetOwnership> {
  note:              string | null
  observations:      AssetObservation[]
  observations_next: string | null
  relations:         AssetRelation[]
  history:           AssetEvent[]
  links?:            { findings: number; flows: number; scans: number; targets: number; notes: number }
  program_scope?:    ProgramScopeItem[]
}

export interface ProgramScopeItem {
  program_id:   number
  program:      string
  snapshot_id:  number
  identifier:   string
  asset_type:   string
  in_scope:     boolean
  bounty:       boolean | null
  max_severity: string | null
  instruction:  string | null
}

export interface AssetQuery {
  type?:         AssetType[]
  review?:       AssetReview[]
  scope?:        AssetScope[]
  search?:       string
  has_findings?: boolean
  active?:       boolean
  sort?:         AssetSort
  cursor?:       string
  limit?:        number
}

export interface AssetGraphNode {
  id:             string
  kind:           'asset' | 'finding' | 'target' | string
  object_id:      number
  label:          string
  level:          number
  group:          string | null
  type:           AssetType | null
  review:         AssetReview | null
  scope:          AssetScope | null
  active:         boolean | null
  confidence:     number | null
  finding_count:  number | null
  degree:         number | null
  severity:       string | null
  status:         string | null
  missing:        boolean
}

export interface AssetGraphEdge {
  id:                string
  source:            string
  target:            string
  relation:          string
  origin:            string
  sources:           Record<string, number>
  confidence:        number
  observation_count: number
  first_seen_at:     string
  last_seen_at:      string
}

export interface AssetGraph {
  focus:         string | null
  depth:         number
  nodes:         AssetGraphNode[]
  edges:         AssetGraphEdge[]
  groups:        { id: string; label: string; node_count: number }[]
  truncated:     boolean
  omitted_edges: number
  node_limit:    number
}

export interface AssetGraphQuery extends Omit<AssetQuery, 'sort' | 'cursor' | 'limit'> {
  focus?:            number
  depth?:            number
  limit?:            number
  include_findings?: boolean
  include_targets?:  boolean
}

export type AssetImportFormat = 'csv' | 'json' | 'openapi' | 'graphql' | 'dns' | 'nmap'

export interface AssetImportInput {
  format:    AssetImportFormat
  content:   string
  dry_run:   boolean
  base_url?: string
}

export interface AssetImportResult {
  dry_run:     boolean
  format:      string
  rows:        number
  valid:       number
  assets:      number
  created:     number
  existing:    number
  relations:   number
  errors:      { row?: number | null; message: string }[]
  error_count: number
  preview:     { row?: number | null; type: string; value: string; exists: boolean }[]
}

export interface GraphViewState {
  type?:             string[] | null
  review?:           string[] | null
  scope?:            string[] | null
  search?:           string | null
  focus?:            number | null
  focus_label?:      string | null
  depth?:            number
  include_findings?: boolean
  include_targets?:  boolean
  layout?:           'force' | 'grouped' | 'radial'
  highlight?:        string | null
}

export interface GraphView {
  id:         number
  name:       string
  state:      GraphViewState
  created_at: string | null
  updated_at: string | null
}

export interface AssetOwnership {
  ownership:        'unverified' | 'verified' | 'disputed' | 'not_owned'
  ownership_method: 'dns_txt' | 'http_file' | 'registrar' | 'program_scope' | 'contract' | 'other' | null
  ownership_note:   string | null
  ownership_at:     string | null
}

export interface AssetProvider {
  name:        string
  title:       string
  needs_key:   boolean
  configured:  boolean
  used_today:  number
  daily_limit: number
}

export interface ProviderLookupResult {
  provider:    string
  domain:      string
  names:       number
  created:     number
  used_today:  number
  daily_limit: number
}

export type { RecheckOutcome, RecheckPlan, RecheckRead, RecheckRun } from './generated/schema'

export type RecheckStep = 'ports' | 'certificates' | 'probe' | 'websockets'
