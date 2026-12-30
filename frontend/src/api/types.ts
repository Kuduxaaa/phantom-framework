/**
 * API data transfer types.
 *
 * Mirrors the backend Pydantic schemas (backend/app/schemas). Enum values
 * are the lower-case strings the API returns.
 */

import type { ProxyStatus } from './proxyTypes'

export type * from './proxyTypes'
export type * from './websocketTypes'
export type * from './interceptTypes'
export type * from './settingsTypes'

export type Platform = 'hackerone' | 'bugcrowd' | 'intigriti' | 'yeswehack' | 'custom'

export type TargetType = 'web' | 'api' | 'mobile' | 'network' | 'cloud' | 'other'

export type TargetStatus = 'active' | 'archived' | 'blacklisted' | 'vulnerable'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type FindingStatus =
  | 'suspected'
  | 'new'
  | 'triaging'
  | 'validated'
  | 'reported'
  | 'accepted'
  | 'resolved'
  | 'duplicate'
  | 'false_positive'
  | 'wont_fix'
  | 'reopened'

export type ScanStatus = 'queued' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'

export type SignatureSource = 'builtin' | 'user'

export type FlowSource = 'proxy' | 'replay' | 'import' | 'intruder' | 'scan'

export interface ScopeRules {
  in: string[]
  out: string[]
  in_urls?: string[]
  out_urls?: string[]
}

export interface WorkspaceStats {
  targets: number
  findings: number
  by_severity: Partial<Record<Severity, number>>
  active_scans: number
  last_activity: string | null
}

export interface Workspace {
  name: string
  platform: Platform
  target_domain: string
  program_url: string | null
  scope_rules: ScopeRules
  scope_enabled: boolean
  created_at: string | null
  updated_at: string | null
  stats: WorkspaceStats | null
}

export interface WorkspaceInput {
  name: string
  platform?: Platform
  target_domain?: string
  program_url?: string | null
  scope_rules?: ScopeRules
  scope_enabled?: boolean
}

export interface Target {
  id: number
  identifier: string
  target_type: TargetType
  status: TargetStatus
  is_wildcard: boolean
  ip_address: string | null
  tech_stack: string[] | null
  risk_score: number
  description: string | null
  last_scanned_at: string | null
  created_at: string | null
  findings_count: number
}

export interface TargetInput {
  identifier: string
  target_type?: TargetType
  description?: string | null
}

export interface TargetPatch {
  target_type?: TargetType
  status?: TargetStatus
  description?: string | null
}

export interface EvidenceMatch {
  url: string | null
  method: string | null
  status_code: number | null
  payload: string | null
  payloads: Record<string, string> | null
  extracted: Record<string, unknown> | null
  headers?: Record<string, string> | null
  reflection?: string | null
}

/**
 * A standard a finding relates to through its CWE (OWASP Top 10:2021, PCI
 * DSS v4.0 6.2.4): a cross-reference, not a compliance statement.
 */
export interface FindingStandard {
  framework: string
  id:        string
  title:     string
  url:       string
}

export interface Finding {
  id: number
  target_id: number
  target_identifier: string | null
  scan_id: number | null
  signature_id: number | null
  title: string
  severity: Severity
  status: FindingStatus
  description: string | null
  affected_url: string | null
  affected_parameter: string | null
  poc: string | null
  remediation: string | null
  evidence: { matches?: EvidenceMatch[]; total_matches?: number; signature_id?: string; limitations?: string } | null
  cvss_score: string | null
  cvss_vector?: string | null
  cvss_version?: '3.1' | '4.0' | null
  cvss_source?: 'computed' | 'provided' | null
  severity_rationale?: string | null
  assignee?: string | null
  is_duplicate?: boolean
  source?: FindingSource
  confidence?: FindingConfidence
  app_version?: string | null
  external_report_id?: number | null
  scope_version?: number | null
  scope_rules?: { in: string[]; out: string[]; enabled?: boolean } | null
  scope_in?: boolean | null
  duplicate_of_id?: number | null
  cwe_id: string | null
  standards?: FindingStandard[]
  remediation_due?: string | null
  risk_accepted_reason?: string | null
  risk_accepted_by?: string | null
  risk_accepted_until?: string | null
  risk_accepted?: boolean
  overdue?: boolean
  cve_id: string | null
  bounty_amount: number | null
  reported_at: string | null
  created_at: string | null
  updated_at: string | null
}

export interface FindingInput {
  target_id: number
  title: string
  severity: Severity
  description?: string | null
  affected_url?: string | null
  poc?: string | null
  remediation?: string | null
}

export type FindingSource = 'scan' | 'manual' | 'agent' | 'import'

export type FindingConfidence = 'tentative' | 'firm' | 'certain'

export interface FindingPatch {
  status?: FindingStatus
  severity?: Severity
  title?: string
  description?: string | null
  remediation?: string | null
  poc?: string | null
  bounty_amount?: number | null
  cvss_vector?: string | null
  cvss_score?: string | null
  severity_rationale?: string | null
  assignee?: string | null
  confidence?: FindingConfidence
  remediation_due?: string | null
}

/** Settings to replace when a scan runs again. */
export interface ScanChanges {
  headers?:   Record<string, string>
  menus?:     boolean
  max_pages?: number
}

export interface ScanConfig {
  engines: string[]
  crawl: { depth: number; max_pages: number; browser?: boolean; menus?: boolean }
  signatures: { ids: string[]; tags: string[]; severities: Severity[]; selection?: 'smart' | 'all' }
  http: { concurrency: number; requests_per_second?: number | null; timeout: number; follow_redirects: boolean; record_history?: boolean; headers: Record<string, string>; session_profile_id?: number | null }
  access?: { enabled: boolean }
  research?: { max_requests: number; max_minutes: number; max_tokens: number; unattended?: boolean }
}

export interface Scan {
  id: number
  target_id: number
  target_identifier: string | null
  scan_type: string
  status: ScanStatus
  config: Partial<ScanConfig> & { url?: string }
  result_summary: Record<string, Record<string, unknown> | string[]>
  error_message: string | null
  findings_count: number
  environment_id: number | null
  started_at: string | null
  completed_at: string | null
  duration_seconds: number | null
  created_at: string | null
}

export interface ScanLogLine {
  ts: number
  level: 'info' | 'warn' | 'error' | 'finding'
  text: string
}

export interface ScanProgress {
  done: number
  total: number
}

export interface ScanDetail extends Scan {
  log: ScanLogLine[]
  progress: Record<string, ScanProgress>
}

export interface ScanInput {
  target_id: number
  url?: string
  config?: Partial<ScanConfig>
  environment_id?: number | null
}

export interface ExecutionEnvironment {
  id:           number
  name:         string
  token_prefix: string
  networks:     string[]
  enabled:      boolean
  last_seen_at: string | null
  created_at:   string
  queued:       number
  running:      number
}

export interface EnvironmentInput {
  name?:      string
  networks?:  string[]
  enabled?:   boolean
}

export interface EngineInfo {
  name: string
  title: string
  description: string
  consumes: string[]
  produces: string[]
}

export interface Signature {
  id: number
  signature_id: string
  name: string
  severity: Severity
  category: string | null
  tags: string[]
  version: string
  author: string | null
  description: string | null
  is_active: boolean
  source: SignatureSource
  execution_count: number
  success_count: number
  updated_at: string | null
}

export interface SignatureDetail extends Signature {
  template: string
}

export interface ValidationReport {
  valid: boolean
  errors: string[]
  metadata: { id?: string; name?: string; severity?: string; requests?: number; matchers?: number }
}

export interface SystemInfo {
  name: string
  version: string
  engines: string[]
  proxy: ProxyStatus
}

/**
 * The emergency stop (`GET /system/halt`): while on, nothing Phantom
 * originates reaches a target.
 */
export interface SafetyState {
  halted:  boolean
  reason:  string | null
  since:   string | null
  stopped: { scans?: number; attacks?: number; repeater?: number }
}

/**
 * Randomness analysis of token samples (`POST /sequencer/analyze`).
 */
export interface SequencerSource {
  kind:      'cookie' | 'header' | 'body'
  name?:     string | null
  pattern?:  string | null
  search?:   string | null
  limit?:    number
}

export interface SequencerReport {
  samples:        number
  distinct:       number
  duplicates:     number
  min_length:     number
  max_length:     number
  alphabet:       number
  estimated_bits: number
  bit_limit:      number
  verdict:        'insufficient' | 'weak' | 'reasonable' | 'strong'
  summary:        string
  positions:      { position: number; distinct: number; entropy: number; bits: number }[]
  fips:           { name: string; passed: boolean; value: number; bounds: string }[]
  fips_note:      string | null
  limitations:    string[]
  flows_read:     number | null
}

export type ScopeKind = 'host' | 'wildcard' | 'ip' | 'cidr' | 'url' | 'app' | 'other'

export type ScopeEligibility = 'eligible' | 'ineligible' | 'unknown'

/**
 * Whether an address is in the workspace's scope (`/scope/check`), so a form
 * can warn before it submits. `reason` names what the scope refused.
 */
export interface ScopeCheck {
  enabled:  boolean
  in_scope: boolean
  reason:   string | null
}

/**
 * One line of a workspace's scope as written (`/scope/entries`).
 */
export interface ScopeEntry {
  id:          number
  value:       string
  kind:        ScopeKind
  effect:      'include' | 'exclude'
  eligibility: ScopeEligibility
  source:      string
  note:        string | null
  starts_on:   string | null
  ends_on:     string | null
  actor:       string
  created_at:  string
  in_effect:   boolean
}

export interface ScopeEntryInput {
  value:        string
  kind?:        ScopeKind | null
  effect:       'include' | 'exclude'
  eligibility?: ScopeEligibility
  note?:        string | null
  starts_on?:   string | null
  ends_on?:     string | null
}

export type DayName = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun'

export interface EngagementWindow {
  days:  DayName[]
  start: string
  end:   string
}

/**
 * A workspace's engagement rules as sent (`PUT /engagement`).
 */
export interface EngagementRules {
  active_testing: boolean
  windows:        EngagementWindow[]
  timezone:       string
  starts_on:      string | null
  ends_on:        string | null
  daily_budget:   number | null
}

/**
 * The rules as read, with their version, today's count and whether
 * active work would be refused right now.
 */
export interface Engagement extends EngagementRules {
  paused_reason?: string | null
  policy_version: number
  today:          { day: string; used: number; remaining: number | null }
  refused_now:    { code: string; message: string } | null
}

export interface AuthorizationDecision {
  id:             number
  created_at:     string
  actor:          'user' | 'agent'
  agent_id:       number | null
  operation:      string
  host:           string | null
  policy_version: number
  outcome:        'allowed' | 'refused'
  reason:         string | null
  message:        string | null
}

export type DiagnosticState = 'ok' | 'warn' | 'fail' | 'off'

export type DiagnosticId = 'database' | 'migrations' | 'storage' | 'disk' | 'scans' | 'background' | 'proxy' | 'safety'

/**
 * One component of a running workstation (`GET /system/diagnostics`).
 */
export interface DiagnosticCheck {
  id:     DiagnosticId
  state:  DiagnosticState
  detail: string
  facts:  Record<string, string | number | boolean | null>
}

export interface WorkspaceUsage {
  days:             number
  flows:            number
  traffic_bytes:    number
  body_store_bytes: number
  file_bytes:       number
  findings:         number
  scans:            number
  requests_sent:    number
  model_tokens:     number
  estimated_cost:   number
}

export interface DataPolicy {
  flow_days:     number | null
  secure_delete: boolean
}

export interface Diagnostics {
  version:  string
  python:   string
  platform: string
  pid:      number
  state:    Exclude<DiagnosticState, 'off'>
  checks:   DiagnosticCheck[]
}

/**
 * First-run setup state (`GET /system/setup`): whether the onboarding
 * was finished.
 */
export interface SetupState {
  completed: boolean
}

export interface RealtimeMessage<T = unknown> {
  type: string
  ts?: number
  data: T
}

export interface FindingChange {
  id:         number
  finding_id: number
  field:      'status' | 'severity' | 'cvss' | 'rationale' | 'assignee' | 'duplicate' | 'confidence' | 'due' | 'risk' | 'retest'
  before:     string | null
  after:      string | null
  actor:      string
  created_at: string | null
}

export interface FindingRetest {
  outcome:     'same' | 'changed' | 'unclear' | 'failed'
  message:     string
  flow_id:     number
  status_code: number | null
}

export interface DuplicateGroup {
  key:        string
  reason:     string
  primary_id: number
  findings:   Finding[]
}

export type FindingImportFormat = 'json' | 'csv' | 'sarif' | 'nuclei' | 'zap' | 'dependencies' | 'sbom'

export interface FindingImportInput {
  format:     FindingImportFormat
  content:    string
  target_id?: number
  dry_run:    boolean
}

export interface FindingImportResult {
  rows:        number
  valid:       number
  created:     number
  existing:    number
  errors:      { row: number; reason: string }[]
  error_count: number
  preview:     { row: number; title: string; severity: string; target: string; existing: boolean }[]
  fresh:       { row: number; title: string; severity: string; target: string; returned: boolean }[]
  notes:       string[]
  dry_run:     boolean
}

export interface CodeSource {
  id:                    number
  name:                  string
  url:                   string
  auth:                  'basic' | 'ssh' | null
  host_key_fingerprint:  string | null
  created_at:            string
}

export interface FindingRequestItem {
  flow_id:     number
  note:        string | null
  actor:       string
  linked_at:   string | null
  method:      string
  url:         string
  status_code: number | null
  captured_at: string | null
  sha256:      string | null
  intact:      boolean | null
  app_version: string | null
}

export interface ExportReview {
  findings:     number
  with_secrets: number
  by_kind:      Record<string, number>
  by_field:     Record<string, number>
  items:        { id: number; title: string; fields: string[]; kinds: string[] }[]
  policy:       string
  checked?:     number | null
}

export type SignatureBulkAction = 'on' | 'off' | 'delete'

export type SignatureKind = 'all' | 'active' | 'custom' | 'imported'

/**
 * What the library shows: a search, a filter and one of its groups.
 */
export interface SignatureMatch {
  search?: string
  kind?:   SignatureKind
  group?:  string
}

/**
 * The signatures an action is for: listed, or all that a match finds.
 */
export type SignatureTarget = { ids: number[] } | { match: SignatureMatch }

export interface SignatureGroup {
  name:    string
  total:   number
  active:  number
  builtin: number
}

export interface SignaturePage {
  items:  Signature[]
  total:  number
  groups: SignatureGroup[]
  counts: Record<SignatureKind, number>
}

/**
 * What an import of Nuclei templates did, or in a dry run would do.
 */
export interface SignatureImportResult {
  dry_run:   boolean
  files:     number
  added:     number
  changed:   number
  unchanged: number
  quiet:     number
  requests:  number
  skipped:   number
  refused:   { reason: string; count: number; examples: { path: string; detail: string }[] }[]
  templates: { id: string; name: string; severity: string; state: 'new' | 'changed' | 'unchanged'; requests: number; quiet: boolean }[]
}

export interface SignatureRevision {
  id:           number
  signature_pk: number
  version:      string | null
  template:     string
  checksum:     string
  source:       'user' | 'builtin'
  actor:        string
  created_at:   string | null
}

export interface ComparedIssue {
  title:      string | null
  severity:   string | null
  url:        string | null
  finding_id: number | null
}

export interface ScanComparison {
  scan_id:    number
  other_id:   number | null
  new:        ComparedIssue[]
  persisting: ComparedIssue[]
  gone:       ComparedIssue[]
  partial?:   boolean
}

export interface ScanSchedule {
  id:           number
  target_id:    number
  name:         string
  url:          string | null
  config:       Record<string, unknown>
  every_hours:  number
  enabled:      boolean
  next_run_at:  string | null
  last_run_at:  string | null
  last_scan_id: number | null
  last_outcome: 'started' | 'refused' | 'skipped' | null
  last_message: string | null
  created_at:   string | null
}

export interface AppNotification {
  id:         number
  kind:       'new_findings' | 'regression' | 'scope_widened' | 'scope_narrowed' | 'new_assets' | 'scan_failed' | string
  title:      string
  body:       string | null
  link:       string | null
  count:      number
  created_at: string | null
  updated_at: string | null
  read_at:    string | null
}

export interface QuietHours {
  until: string | null
  daily: { start: string; end: string; tz: string } | null
}

export interface RepositoryChange {
  path:      string
  id?:       string | null
  name?:     string | null
  severity?: string | null
  errors?:   string[]
}

export interface TemplateRepository {
  id:             number
  name:           string
  url:            string
  pinned_version: string | null
  pinned_sha256:  string | null
  installed_at:   string | null
  checked_at:     string | null
  status:         'new' | 'review' | 'current' | 'mismatch' | 'failed' | string
  message:        string | null
  installed:      number
  pending: {
    version:    string
    sha256:     string
    fetched_at: string
    review: {
      added:     RepositoryChange[]
      changed:   RepositoryChange[]
      removed:   RepositoryChange[]
      unchanged: number
      invalid:   (RepositoryChange & { errors: string[] })[]
      conflicts: RepositoryChange[]
    }
  } | null
}

export type RepositoryPending = NonNullable<TemplateRepository['pending']>

export interface CveMetric {
  score:    number | null
  vector:   string | null
  severity: string | null
  source:   string | null
}

export interface CveLibrary {
  updated_at: string | null
  exploited:  number
  scored:     number
  kev_date:   string | null
  epss_date:  string | null
  recent_at?: string | null
  recent_failed?: boolean
}

export interface CveEntry {
  cve_id:     string
  exploited:  boolean
  date_added: string | null
  due_date:   string | null
  ransomware: string | null
  vendor:     string | null
  product:    string | null
  name:       string | null
  action:     string | null
  epss:       number | null
  percentile: number | null
}

export interface CveData {
  cve_id:     string
  nvd:        { cvss_v40: CveMetric | null; cvss_v31: CveMetric | null; published: string | null; status: string | null; description: string | null } | null
  epss:       { score: number; percentile: number; date: string | null } | null
  kev:        { date_added: string | null; due_date: string | null; ransomware: string | null; vendor: string | null; product: string | null } | null
  errors:     Record<string, string> | null
  fetched_at: string | null
}
