/**
 * API contract of /api/v1, generated from the backend's OpenAPI document.
 * Do not edit: run `python -m scripts.api_types` in backend/ after a
 * schema change. CI fails when this file is stale.
 */

/* eslint-disable */

export interface AccessAccount {
  key: string
  profile_id?: number | null
  name: string
  role?: string | null
  warning?: 'signed_out' | 'no_sign_in' | 'got_everything' | null
}

export interface AccessCell {
  verdict?: 'waiting' | 'owner' | 'same' | 'different' | 'refused' | 'failed'
  reason?: string | null
  status?: number | null
  size?: number | null
  similarity?: number | null
  duration_ms?: number | null
  flow_id?: number | null
  error?: string | null
  was?: 'waiting' | 'owner' | 'same' | 'different' | 'refused' | 'failed' | null
}

export interface AccessCheckCreate {
  flow_ids: number[]
  unsafe?: boolean
  name?: string | null
  profile_ids?: number[] | null
  owner?: string | null
  trusted?: string[]
  rate?: number
}

export interface AccessCheckRead {
  id: number
  previous_id?: number | null
  name: string
  status: 'running' | 'completed' | 'cancelled' | 'stopped' | 'failed'
  actor: 'user' | 'agent'
  accounts: AccessAccount[]
  options: app__schemas__access_checks__AccessOptions
  skipped: Record<string, number>
  counts: Record<string, number>
  total: number
  sent: number
  error?: string | null
  created_at?: string | null
  finished_at?: string | null
  rows: AccessRowRead[]
}

export interface AccessCheckSummary {
  id: number
  previous_id?: number | null
  name: string
  status: 'running' | 'completed' | 'cancelled' | 'stopped' | 'failed'
  actor: 'user' | 'agent'
  accounts: AccessAccount[]
  options: app__schemas__access_checks__AccessOptions
  skipped: Record<string, number>
  counts: Record<string, number>
  total: number
  sent: number
  error?: string | null
  created_at?: string | null
  finished_at?: string | null
}

export interface AccessCheckUpdate {
  name?: string | null
  owner?: string | null
  trusted?: string[] | null
}

export interface AccessExpectationRead {
  id: number
  method: string
  host: string
  pattern: string
  created_at?: string | null
}

export interface AccessFindingCreate {
  account?: string | null
}

export interface AccessFindingRead {
  finding_id: number
  title: string
  row: AccessRowRead
}

export interface AccessOptions_Input {
  enabled?: boolean
}

export interface AccessPreview {
  requests: number
  changing: number
  capped: boolean
  hosts: string[]
  out_of_scope: string[]
  skipped: Record<string, number>
  owners: Record<string, number>
  unknown: number
  label: string
}

export interface AccessRowRead {
  id: number
  position: number
  flow_id: number
  baseline_flow_id?: number | null
  method: string
  scheme: string
  host: string
  port: number
  path: string
  query?: string | null
  pattern: string
  status_code?: number | null
  size?: number | null
  owner?: string | null
  facts: Record<string, unknown>
  cells: Record<string, AccessCell>
  state: 'waiting' | 'exposed' | 'open' | 'generic' | 'unclear' | 'protected' | 'public' | 'expected'
  score: number
  note?: string | null
  change?: 'fixed' | 'new' | 'still' | null
  finding_id?: number | null
}

export interface AccessSelection {
  flow_ids: number[]
  unsafe?: boolean
}

export interface AccessSession {
  required: boolean
  signed_in: boolean
}

export interface AccountCreate {
  provider?: 'hackerone' | 'bugcrowd'
  label: string
  username: string
  token: string
}

export interface AccountRead {
  id: number
  provider: string
  label: string
  username: string
  status: string
  status_message?: string | null
  capabilities?: string[]
  checked_at?: string | null
  synced_at?: string | null
  created_at?: string | null
  program_count?: number
}

export interface AccountUpdate {
  label?: string | null
  token?: string | null
}

export interface AffixStep {
  op: 'prefix' | 'suffix'
  value: string
}

export interface AgentApprovalRead {
  id: number
  operation: string
  host: string
  detail?: string | null
  agent_id?: number | null
  agent_label?: string | null
  status: string
  created_at: string
  decided_at?: string | null
  used_at?: string | null
  expires_at: string
}

export interface AgentRead {
  id: string
  display_name: string
  implementation: string | null
  implementation_version: string | null
  connection_type: string
  protocol_version: string | null
  declared_capabilities: Record<string, unknown>
  granted: Record<string, string[]>
  status: 'disconnected' | 'connecting' | 'connected' | 'degraded' | 'expired' | 'revoked'
  token_id: number
  token_name: string
  token_prefix: string
  token_expires_at: string | null
  first_seen_at: string | null
  last_seen_at: string | null
  last_ip: string | null
  open_streams: number
  provider?: ProviderBrief | null
}

export interface AgentRename {
  display_name: string
}

export interface AnalyticsRead {
  reports: number
  by_state: Record<string, number>
  by_severity: Record<string, number>
  by_outcome?: Record<string, number>
  accepted: number
  duplicates: number
  earned: (Record<string, unknown>)[]
  earned_totals: Record<string, number>
}

export type AnnotationActor = 'user' | 'agent'

export interface AnnotationBatch {
  kind: AnnotationKind
  ids: number[]
  bookmarked?: boolean | null
  add_tag_ids?: number[]
  remove_tag_ids?: number[]
}

export interface AnnotationBatchResult {
  kind: AnnotationKind
  affected: number
  annotations: AnnotationRead[]
}

export type AnnotationKind = 'flow' | 'target' | 'finding' | 'asset'

export interface AnnotationRead {
  id?: number | null
  object_kind: AnnotationKind
  object_id: number
  bookmarked?: boolean
  note?: string | null
  tag_ids?: number[]
  actor?: AnnotationActor | null
  created_at?: string | null
  updated_at?: string | null
}

export interface AnnotationUpsert {
  bookmarked?: boolean | null
  note?: string | null
  tag_ids?: number[] | null
}

export interface ApprovalCreate {
  conversation_id?: number | null
  task_id?: number | null
  lease_id?: string | null
  operation: string
  resources?: Ref[]
  grant?: string | null
  reason?: string | null
  expires_in?: number | null
}

export interface ApprovalMode {
  mode: 'ask' | 'allowed'
}

export interface ApprovalRead {
  id: number
  conversation_id: number | null
  task_id: number | null
  message_id: number | null
  requested_by: Participant
  operation: string
  resources: (Record<string, unknown>)[]
  grant: string | null
  reason: string | null
  state: 'pending' | 'approved' | 'denied' | 'expired'
  expires_at: string | null
  decided_at: string | null
  decided_by: string | null
  note: string | null
  created_at: string | null
}

export interface AssetCounts {
  total: number
  by_type: Record<string, number>
  by_review: Record<string, number>
  by_scope: Record<string, number>
  inactive: number
  pending_flows: number
  flow_watermark: number
  synced_at?: string | null
  rebuilt_at?: string | null
}

export interface AssetCreate {
  type: 'domain' | 'subdomain' | 'ip' | 'service' | 'endpoint' | 'parameter' | 'api' | 'technology' | 'certificate' | 'websocket' | 'email' | 'repository' | 'cloud_resource'
  value: string
  method?: string | null
  name?: string | null
  location?: string | null
  kind?: string | null
  title?: string | null
  review?: 'discovered' | 'accepted' | 'ignored' | null
  custom_fields?: Record<string, string> | null
  note?: string | null
}

export interface AssetDetail {
  id: number
  type: 'domain' | 'subdomain' | 'ip' | 'service' | 'endpoint' | 'parameter' | 'api' | 'technology' | 'certificate' | 'websocket' | 'email' | 'repository' | 'cloud_resource'
  key: string
  value: string
  host?: string | null
  review: 'discovered' | 'accepted' | 'ignored'
  scope: string
  active: boolean
  confidence: number
  observation_count: number
  first_seen_at: string
  last_seen_at: string
  reviewed_at?: string | null
  origin: string
  actor: string
  sources?: Record<string, SourceSummary>
  attributes?: Record<string, unknown>
  custom_fields?: Record<string, string>
  ownership?: string
  ownership_method?: string | null
  ownership_note?: string | null
  ownership_at?: string | null
  finding_count?: number
  bookmarked?: boolean
  tag_ids?: number[]
  has_note?: boolean
  note?: string | null
  observations?: app__schemas__assets__asset__ObservationRead[]
  observations_next?: string | null
  relations?: RelationRead[]
  history?: app__schemas__assets__asset__EventRead[]
  links?: AssetLinks
  program_scope?: ProgramScopeItem[]
}

export interface AssetLinks {
  findings?: number
  flows?: number
  scans?: number
  targets?: number
  notes?: number
}

export interface AssetPage {
  items: AssetSummary[]
  total: number
  next_cursor?: string | null
}

export interface AssetSummary {
  id: number
  type: 'domain' | 'subdomain' | 'ip' | 'service' | 'endpoint' | 'parameter' | 'api' | 'technology' | 'certificate' | 'websocket' | 'email' | 'repository' | 'cloud_resource'
  key: string
  value: string
  host?: string | null
  review: 'discovered' | 'accepted' | 'ignored'
  scope: string
  active: boolean
  confidence: number
  observation_count: number
  first_seen_at: string
  last_seen_at: string
  reviewed_at?: string | null
  origin: string
  actor: string
  sources?: Record<string, SourceSummary>
  attributes?: Record<string, unknown>
  custom_fields?: Record<string, string>
  ownership?: string
  ownership_method?: string | null
  ownership_note?: string | null
  ownership_at?: string | null
  finding_count?: number
  bookmarked?: boolean
  tag_ids?: number[]
  has_note?: boolean
}

export interface AssetUpdate {
  review?: 'discovered' | 'accepted' | 'ignored' | null
  custom_fields?: Record<string, string> | null
  note?: string | null
  ownership?: 'unverified' | 'verified' | 'disputed' | 'not_owned' | null
  ownership_method?: 'dns_txt' | 'http_file' | 'registrar' | 'program_scope' | 'contract' | 'other' | null
  ownership_note?: string | null
}

export interface AttachmentCreate {
  file_id: number
  kind: 'finding' | 'report'
  object_id: number
  note?: string | null
}

export interface AttachmentRead {
  id: number
  file_id: number | null
  kind: 'finding' | 'report'
  object_id: number
  object_label?: string | null
  revision: number | null
  name: string
  size: number
  sha256: string
  mime: string
  note: string | null
  actor: 'user' | 'agent'
  agent_id: number | null
  created_at: string
  updated_at: string
  file_exists: boolean
  file_name?: string | null
  file_state?: 'active' | 'archived' | 'trashed' | null
  changed?: boolean
  app_version?: string | null
}

export interface AttachmentUpdate {
  note?: string | null
  repin?: boolean
}

export interface AttackCreate {
  name?: string | null
  flow_id?: number | null
  scheme?: 'http' | 'https' | null
  host?: string | null
  port?: number | null
  template?: string | null
  auto_mark?: boolean
  strategy?: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  payload_sets?: PayloadSetSpec[]
  matchers?: (StatusMatcher | LengthMatcher | TextMatcher | TimeMatcher)[]
  options?: RunOptionsSpec
}

export interface AttackPath {
  length: number
  terminal: string
  severity?: string | null
  links?: AttackPathLink[]
}

export interface AttackPathLink {
  objective: string
  title: string
  outcome: string
  evidence_path: string
  severity?: string | null
  tactic?: string | null
  via_facts?: string[]
}

export interface AttackPathsRead {
  plan_id: number
  paths?: AttackPath[]
  reach?: ChainReachRead | null
}

export interface AttackRead {
  id: number
  name: string
  status: 'draft' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'
  actor: 'user' | 'agent'
  strategy: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  source_flow_id?: number | null
  scheme: string
  host: string
  port: number
  total: number
  sent: number
  errors: number
  matched: number
  next_index: number
  rate?: number | null
  active?: boolean
  error?: string | null
  started_at?: string | null
  finished_at?: string | null
  created_at?: string | null
  updated_at?: string | null
  template: string
  positions: app__schemas__intruder__attack__PositionRead[]
  payload_sets: (Record<string, unknown>)[]
  matchers: (Record<string, unknown>)[]
  options: Record<string, unknown>
}

export interface AttackSummary {
  id: number
  name: string
  status: 'draft' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'
  actor: 'user' | 'agent'
  strategy: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  source_flow_id?: number | null
  scheme: string
  host: string
  port: number
  total: number
  sent: number
  errors: number
  matched: number
  next_index: number
  rate?: number | null
  active?: boolean
  error?: string | null
  started_at?: string | null
  finished_at?: string | null
  created_at?: string | null
  updated_at?: string | null
}

export interface AttackUpdate {
  name?: string | null
  scheme?: 'http' | 'https' | null
  host?: string | null
  port?: number | null
  template?: string | null
  strategy?: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb' | null
  payload_sets?: PayloadSetSpec[] | null
  matchers?: (StatusMatcher | LengthMatcher | TextMatcher | TimeMatcher)[] | null
  options?: RunOptionsSpec | null
}

export interface AuditIntegrity {
  ok: boolean
  seals: number
  sealed_rows: number
  unsealed_rows: number
  head_hash: string
  anchor: string
  broken?: Record<string, unknown> | null
}

export interface AuditPage {
  items: AuditRead[]
  next_before: number | null
}

export interface AuditRead {
  id: number
  at: string | null
  actor: string
  agent_id: string | null
  agent_name: string | null
  token_id: number | null
  transport: string
  operation: string
  resource: string | null
  action: string | null
  outcome: 'ok' | 'denied' | 'error'
  error_code: string | null
  object_refs: Record<string, unknown> | null
}

export interface Authorization {
  granted_by: string
  reference?: string | null
  starts_on?: string | null
  ends_on?: string | null
  note?: string | null
}

export interface AutopilotCreate {
  target_id: number
  url?: string | null
  goal?: string | null
  unattended?: boolean
  session_profile_id?: number | null
  headers?: Record<string, unknown> | null
}

export interface AutopilotRead {
  id: number
  target_id: number
  target_identifier?: string | null
  scan_id?: number | null
  report_id?: number | null
  goal?: string | null
  goal_applied?: boolean
  unattended?: boolean
  status: AutopilotStatus
  stage: AutopilotStage
  actor?: string
  timeline?: TimelineEntry[]
  summary?: AutopilotSummary
  error?: string | null
  started_at?: string | null
  finished_at?: string | null
  created_at?: string | null
}

export interface AutopilotRedirect {
  goal?: string | null
}

export type AutopilotStage = 'scan' | 'verify' | 'report' | 'done'

export type AutopilotStatus = 'running' | 'paused' | 'completed' | 'stopped' | 'failed'

export interface AutopilotSummary {
  findings_total?: number
  findings_proven?: number
  findings_tentative?: number
  checks_skipped?: string[]
}

export interface Backlinks {
  object: NoteLinkRead
  notes: NoteSummary[]
}

export interface BlockerRead {
  objective: string
  title: string
  status: string
  reason: string
}

export interface BodyStoreStats {
  bodies: number
  bytes: number
  references: number
  orphans: number
}

export interface BodyStoreVerify {
  checked: number
  broken: string[]
  orphans_removed: number
}

export interface Body_check_source_api_v1_findings_source_post {
  file: string
}

export interface Body_import_graphql_api_v1_collections_import_graphql_post {
  file: string
}

export interface Body_import_har_api_v1_flows_import_post {
  file: string
}

export interface Body_import_openapi_api_v1_collections_import_openapi_post {
  file: string
}

export interface Body_import_postman_api_v1_collections_import_postman_post {
  file: string
}

export interface Body_import_signatures_api_v1_signatures_import_post {
  file: string
}

export interface Body_install_plugin_api_v1_plugins_post {
  file: string
  signature?: string | null
}

export interface Branding {
  org_name?: string | null
  accent_color?: string | null
  footer?: string | null
}

export interface BrowserAccountSave {
  profile_id?: number | null
  name?: string | null
}

export interface BrowserAct {
  action: 'click' | 'fill' | 'select' | 'press' | 'hover' | 'scroll' | 'back' | 'forward' | 'reload' | 'wait'
  ref?: string | null
  value?: string | null
  key?: string | null
  down?: boolean
  allow_changes?: boolean
}

export interface BrowserCapture {
  page_id: string
  finding_id?: number | null
  note?: string | null
}

export interface BrowserCaptureRead {
  file: FileRead
  page: BrowserPage
  attachment_id?: number | null
  linked_flow_id?: number | null
}

export interface BrowserControl {
  holder?: 'user' | null
}

export interface BrowserDriveRead {
  running: boolean
  windowed?: boolean
  sessions: BrowserSeatRead[]
}

export interface BrowserEvidenceRead {
  finding_id: number
  file?: FileRead | null
  linked_flow_ids: number[]
}

export interface BrowserInput {
  kind: 'click' | 'text' | 'key' | 'scroll' | 'back' | 'forward' | 'reload'
  x?: number | null
  y?: number | null
  text?: string | null
  dy?: number
}

export interface BrowserOpen {
  url: string
  page_id?: string | null
}

export interface BrowserPage {
  id: string
  url: string
  title: string
  flow_id?: number | null
  host_flows?: number
}

export interface BrowserProof {
  proven: boolean
  message: string
  step: BrowserStepRead
}

export interface BrowserResult {
  step: BrowserStepRead
  page?: Record<string, unknown> | null
}

export interface BrowserSeatCreate {
  name?: string | null
  profile_id?: number | null
}

export interface BrowserSeatRead {
  name: string
  isolated: boolean
  profile_id?: number | null
  holder?: 'agent' | 'user' | null
  by?: string | null
  live?: boolean
  busy?: boolean
  url?: string | null
}

export interface BrowserSessionRead {
  pid: number
  profile: string
  executable: string
  started_at: string
}

export interface BrowserStatus {
  executable?: string | null
  headless?: boolean
  sessions: BrowserSessionRead[]
  profile?: boolean
}

export interface BrowserStepEvidence {
  finding_id: number
  note?: string | null
}

export interface BrowserStepRead {
  id: number
  session: string
  actor: string
  agent_label?: string | null
  action: string
  target?: string | null
  url?: string | null
  title?: string | null
  status: 'done' | 'held' | 'failed'
  note?: string | null
  requests: (Record<string, unknown>)[]
  console: (Record<string, unknown>)[]
  dialogs: (Record<string, unknown>)[]
  proof?: string | null
  picture: boolean
  duration_ms: number
  created_at?: string | null
}

export interface BulkResult {
  updated: number
  ids?: number[]
}

export interface BulkReview {
  ids: number[]
  review: 'discovered' | 'accepted' | 'ignored'
}

export interface CancelResult {
  tab_id: number
  cancelled: boolean
}

export interface CapabilityCheck {
  id: string
  known: boolean
  label?: string | null
  grant?: string | null
  agents?: boolean
  granted?: boolean | null
}

export interface CapacityRead {
  plan_id: number
  active: number
  max_active: number
  slots: number
  dispatchable?: string[]
  lanes: number
  per_objective_requests?: number | null
}

export interface CaptureCounters {
  skipped: number
  skipped_by_reason: Record<string, number>
  dropped: number
  buffered_bytes: number
  budget_truncations: number
  ws_dropped_frames?: number
}

export interface CaptureRuleRead {
  id: string
  enabled: boolean
  action: 'include' | 'exclude'
  field: 'host' | 'method' | 'path' | 'extension' | 'mime'
  operator: 'equals' | 'contains' | 'starts_with' | 'ends_with' | 'wildcard' | 'regex' | 'one_of'
  value: string
  negate: boolean
  note?: string | null
}

export interface CaptureRuleSpec {
  id?: string | null
  enabled?: boolean
  action: 'include' | 'exclude'
  field: 'host' | 'method' | 'path' | 'extension' | 'mime'
  operator: 'equals' | 'contains' | 'starts_with' | 'ends_with' | 'wildcard' | 'regex' | 'one_of'
  value: string
  negate?: boolean
  note?: string | null
}

export interface CaptureSettings {
  in_scope_only: boolean
  exclude_static: boolean
  rules: CaptureRuleRead[]
  max_body_bytes: number
  memory_budget_bytes: number
  default_max_body_bytes: number
  ws_max_frames: number
  ws_max_bytes: number
  static_preset: StaticPreset
  counters: CaptureCounters
}

export interface CaptureSettingsUpdate {
  in_scope_only?: boolean
  exclude_static?: boolean
  rules?: CaptureRuleSpec[]
  max_body_bytes?: number | null
  memory_budget_bytes?: number | null
  ws_max_frames?: number | null
  ws_max_bytes?: number | null
}

export interface CaseStep {
  op: 'case'
  mode: 'upper' | 'lower'
}

export interface CatalogCreate {
  url: string
}

export interface CatalogEntryRead {
  id: string
  name: string
  version: string
  description?: string
  license: string
  source: string
  publisher: string
  security: string
  permissions?: Permission[]
  package: string
  sha256: string
  signature?: string | null
  signed_by?: string | null
  installed_version?: string | null
}

export interface CatalogInstall {
  plugin_id: string
}

export interface CatalogRead {
  id: number
  name: string
  url: string
  fetched_at?: string | null
  error?: string | null
  entries: CatalogEntryRead[]
}

export interface CategoryList {
  suggested: string[]
  in_use: string[]
}

export interface CategoryRead {
  id: string
  label: string
  count: number
}

export interface CertificateRead {
  host: string
  port: number
  subject: string
  issuer: string
  not_after: string
  names: string[]
}

export interface CertificateResult {
  certificates: CertificateRead[]
  skipped: PortSkip[]
  created: number
}

export interface ChainReachRead {
  tactics?: string[]
  first?: string | null
  last?: string | null
  span?: number
  from_entry?: boolean
  reaches_impact?: boolean
  complete?: boolean
}

export interface CheckRead {
  id: string
  ok: boolean
  blocking: boolean
  message: string
}

export interface CheckResultRead {
  check: string
  held?: boolean[]
}

export interface ClientInfo {
  name: string
  version?: string | null
}

export interface CodeSourceCheck {
  ref: string
  target_id: number
  dry_run?: boolean
}

export interface CodeSourceCreate {
  name: string
  url: string
  username?: string | null
  token?: string | null
  private_key?: string | null
}

export interface CodeSourceRead {
  id: number
  name: string
  url: string
  auth?: 'basic' | 'ssh' | null
  host_key_fingerprint?: string | null
  created_at: string
}

export interface CollectionDetail {
  id: number
  name: string
  description?: string | null
  item_count: number
  created_at: string
  updated_at?: string | null
  items: CollectionItemRead[]
}

export interface CollectionDuplicate {
  name?: string | null
}

export interface CollectionExport {
  format?: string
  name: string
  description?: string | null
  items?: ItemInput[]
}

export interface CollectionItemRead {
  id: number
  collection_id: number
  position: number
  name: string
  raw: string
  scheme: 'http' | 'https'
  host?: string | null
  port?: number | null
  settings: TabSettings
  note?: string | null
  actor: string
  created_at: string
  updated_at?: string | null
}

export type CollectionOrigin = 'manual' | 'duplicate'

export interface CollectionRead {
  id: number
  uid: string
  name: string
  description?: string | null
  category?: string | null
  tags?: string[]
  origin: CollectionOrigin
  source_ref?: string | null
  actor: PayloadActor
  builtin?: boolean
  read_only?: boolean
  item_count: number
  total_bytes: number
  archived: boolean
  archived_at?: string | null
  created_at?: string | null
  updated_at?: string | null
}

export interface CollectionSourceSpec {
  kind: 'collection'
  collection_id: number
}

export interface CommentCreate {
  body: string
  section_id?: number | null
}

export interface CommentRead {
  id: number
  report_id: number
  section_id?: number | null
  author: string
  body: string
  resolved: boolean
  resolved_at?: string | null
  created_at?: string | null
  updated_at?: string | null
}

export interface CommentUpdate {
  body?: string | null
  resolved?: boolean | null
}

export interface ComparedIssue {
  title?: string | null
  severity?: string | null
  url?: string | null
  finding_id?: number | null
}

export interface ComparisonCreate {
  title: string
  left_flow_id?: number | null
  right_flow_id?: number | null
  options?: ComparisonOptions
  note?: string | null
  pinned?: boolean
}

export interface ComparisonFlow {
  id: number
  method: string
  scheme: string
  host: string
  port: number
  path: string
  status_code?: number | null
  request_size?: number
  response_size?: number
  captured_at?: string | null
  missing?: boolean
}

export interface ComparisonOptions {
  part?: 'request' | 'response'
  view?: 'split' | 'unified' | 'bytes'
  body_only?: boolean
  pretty?: boolean
  ignore_whitespace?: boolean
  collapse?: boolean
  ignored_headers?: string[]
}

export interface ComparisonRead {
  id: number
  title?: string | null
  saved: boolean
  pinned: boolean
  left_flow_id?: number | null
  right_flow_id?: number | null
  left?: ComparisonFlow | null
  right?: ComparisonFlow | null
  options: ComparisonOptions
  note?: string | null
  actor: string
  created_at?: string | null
  updated_at?: string | null
}

export interface ComparisonUpdate {
  left_flow_id?: number | null
  right_flow_id?: number | null
  options?: ComparisonOptions | null
  title?: string | null
  note?: string | null
  pinned?: boolean | null
}

export interface ConnectionsStatus {
  auth_mode: 'token' | 'dev'
  dev_mode: boolean
  mcp_paths: string[]
  tokens_active: number
  tokens_total: number
  agents_total: number
  agents_online: number
  open_streams: number
  audit_last_24h: number
  approvals_pending?: number
}

export interface ContentRead {
  id: string
  scope: string
  version: string
  number: number
  part: string
  reference_material?: boolean
  notice: string
  text?: string | null
  tokens?: number
  total_tokens?: number
  truncated?: boolean
  budget?: number
  budget_exhausted?: boolean
  sections?: (Record<string, unknown>)[]
  references?: ReferenceRead[]
  missing_grants?: string[]
}

export interface ContextObject {
  kind: string
  id?: number | null
  status?: string | null
}

export interface ContextRead {
  window: string | null
  version: number
  updated_at: string | null
  shared: boolean
  untrusted?: boolean
  redacted: boolean
  notice: string
  context: Record<string, unknown> | null
}

export interface ConversationCreate {
  title?: string | null
  agent_id?: string | null
  provider_id?: string | null
  share_context?: boolean | null
  model?: string | null
  confirm_sharing?: boolean
  bypass_approvals?: boolean | null
}

export interface ConversationPage {
  items: ConversationRead[]
  next_offset?: number | null
}

export interface ConversationRead {
  id: number
  title: string
  agent_id: string | null
  provider_id: string | null
  pinned: boolean
  archived_at: string | null
  share_context: boolean
  model?: string | null
  sharing_confirmed_at?: string | null
  allowed_tools?: string[] | null
  bypass_approvals?: boolean
  scan_id?: number | null
  parent_id?: number | null
  created_by: Participant
  created_at: string | null
  updated_at: string | null
  last_seq: number
  last_event_id: number | null
  last_message_at: string | null
}

export interface ConversationUpdate {
  title?: string | null
  pinned?: boolean | null
  archived?: boolean | null
  share_context?: boolean | null
  model?: string | null
  confirm_sharing?: boolean | null
  allowed_tools?: string[] | null
  bypass_approvals?: boolean | null
}

export interface CookieInput {
  name: string
  value?: string | null
  domain: string
  path?: string
  host_only?: boolean
}

export interface CookieRead {
  name: string
  domain: string
  path: string
  host_only: boolean
  hint?: string
}

export interface CrawlOptions {
  depth?: number
  max_pages?: number
  api_metadata?: boolean
  browser?: boolean
  browser_pages?: number
  menus?: boolean
  historical?: boolean
}

export interface CveEntry {
  cve_id: string
  exploited: boolean
  date_added?: string | null
  due_date?: string | null
  ransomware?: string | null
  vendor?: string | null
  product?: string | null
  name?: string | null
  action?: string | null
  epss?: number | null
  percentile?: number | null
}

export interface CveLibraryRead {
  updated_at?: string | null
  exploited?: number
  scored?: number
  kev_date?: string | null
  epss_date?: string | null
  recent_at?: string | null
  recent_failed?: boolean
}

export interface DailyWindow {
  start: string
  end: string
  tz?: string
}

export interface DashboardRead {
  program_id: number
  scope_version: number
  scope_items: number
  scope_fetched_at?: string | null
  last_change_at?: string | null
  last_change?: Record<string, number> | null
  pending_review?: boolean
  notes?: string | null
  in_use?: boolean
  active_testing?: boolean | null
  paused_reason?: string | null
  starts_on?: string | null
  ends_on?: string | null
  daily_budget?: number | null
  targets?: number
  findings?: Record<string, number>
  drafts?: Record<string, number>
  last_activity?: string | null
}

export interface DataPolicy {
  flow_days?: number | null
  secure_delete?: boolean
}

export interface DecisionRead {
  id: number
  created_at: string
  actor: 'user' | 'agent'
  agent_id?: number | null
  operation: string
  host?: string | null
  policy_version: number
  outcome: 'allowed' | 'refused'
  reason?: string | null
  message?: string | null
}

export type Delivery = 'queued' | 'delivered' | 'failed'

export interface DeliveryRead {
  id: number
  delivery_id: string
  event: string
  status: 'pending' | 'delivered' | 'failed'
  attempts: number
  response_code?: number | null
  error?: string | null
  next_attempt_at?: string | null
  delivered_at?: string | null
  created_at: string
  payload: Record<string, unknown>
}

export interface DeltaCreate {
  text: string
  offset?: number | null
}

export interface DeltaRead {
  message_id: number
  offset: number
  length: number
}

export interface DependencyCheck {
  id: string
  range: string
  status: string
  version?: string | null
  scope?: string | null
}

export interface DiffRead {
  from_number: number
  to_number: number
  from_version: string
  to_version: string
  changed: string[]
  diff: string
}

export interface DispatchRead {
  brief: ObjectiveBrief
  plan: PlanRead
}

export interface DispatchRequest {
  expected_revision: number
}

export interface DraftDiscover {
  kind: 'openai' | 'anthropic' | 'deepseek' | 'gemini' | 'openai_compatible' | 'ollama' | 'lmstudio'
  base_url: string
  mode?: 'remote' | 'local' | null
  local_confirmed?: boolean
  secret?: string | null
  provider_id?: number | null
}

export interface DraftHandoff {
  confirm: true
}

export interface DraftRead {
  id: number
  finding_id: number
  program_id?: number | null
  program_name?: string | null
  provider?: string | null
  title: string
  asset?: string | null
  weakness?: string | null
  severity?: string | null
  summary?: string | null
  steps?: string | null
  impact?: string | null
  status: 'draft' | 'handed_off'
  handed_off_at?: string | null
  checks: CheckRead[]
  ready: boolean
  markdown: string
  submit_url?: string | null
  external_report_id?: number | null
  updated_at?: string | null
}

export interface DraftUpdate {
  title?: string | null
  asset?: string | null
  weakness?: string | null
  severity?: 'none' | 'low' | 'medium' | 'high' | 'critical' | null
  summary?: string | null
  steps?: string | null
  impact?: string | null
}

export interface DuplicateGroup {
  key: string
  reason: string
  primary_id: number
  findings: FindingRead[]
}

export interface EngagementInput {
  active_testing?: boolean
  windows?: WindowInput[]
  timezone?: string
  starts_on?: string | null
  ends_on?: string | null
  daily_budget?: number | null
}

export interface EngagementRead {
  active_testing: boolean
  windows: Window[]
  timezone: string
  starts_on?: string | null
  ends_on?: string | null
  daily_budget?: number | null
  paused_reason?: string | null
  policy_version: number
  today: EngagementToday
  refused_now?: EngagementRefusalRead | null
}

export interface EngagementRefusalRead {
  code: string
  message: string
}

export interface EngagementToday {
  day: string
  used: number
  remaining?: number | null
}

export interface EngineInfo {
  name: string
  title: string
  description: string
  consumes: string[]
  produces: string[]
}

export interface EnvironmentCreate {
  name: string
  networks: string[]
}

export interface EnvironmentRead {
  id: number
  name: string
  token_prefix: string
  networks: string[]
  enabled: boolean
  last_seen_at?: string | null
  created_at: string
  queued?: number
  running?: number
}

export interface EnvironmentSecret {
  environment: EnvironmentRead
  token: string
}

export interface EnvironmentUpdate {
  name?: string | null
  networks?: string[] | null
  enabled?: boolean | null
}

export interface EstimatePosition {
  name: string
  base: string
  set?: string | null
  count: number
}

export interface EstimateRead {
  total: number
  strategy: string
  positions: EstimatePosition[]
  sets: EstimateSet[]
  warnings: string[]
  problems: string[]
  can_start: boolean
  baseline?: boolean
  seconds: number
  quota: QuotaRead
}

export interface EstimateSet {
  key: string
  kind: 'collection' | 'list' | 'numbers' | 'null'
  count: number
  steps: string[]
  collection_id?: number | null
  collection_name?: string | null
}

export interface EvidenceChoice {
  finding_id: number
  flow_ids: number[]
}

export interface ExecutiveSummary {
  workspace: string
  generated_at: string
  risk: RiskRead
  trend: WeekRead[]
  remediation: RemediationRead
  coverage: app__services__executive_summary__CoverageRead
  scope: ScopeRead
}

export interface ExpectCheckRead {
  type: string
  part?: string | null
  words?: string[]
  status?: number[]
  regex?: string[]
  size?: number[]
  dsl?: string[]
  callback?: string | null
  negative?: boolean
}

export interface ExportRedactionPolicy {
  mode?: 'redact' | 'reveal' | 'ask'
}

export interface ExportReview {
  findings: number
  with_secrets: number
  by_kind?: Record<string, number>
  by_field?: Record<string, number>
  items?: ExportReviewItem[]
  policy: string
  checked?: number | null
}

export interface ExportReviewItem {
  id: number
  title: string
  fields: string[]
  kinds: string[]
}

export interface ExternalReportRead {
  id: number
  account_id: number
  provider: string
  provider_id: string
  title: string
  state: string
  url: string
  program_handle?: string | null
  severity?: string | null
  reported_at?: string | null
  closed_at?: string | null
  synced_at?: string | null
  finding_ids?: number[]
}

export interface ExtractorRead {
  name: string
  type: string
  regex?: string[]
  header?: string | null
  json_path?: string[]
}

export interface FactRead {
  fact_key: string
  producer_key: string
  evidence_path: string
  revoked?: boolean
  revoked_reason?: string | null
}

export interface FactRecord {
  fact_key: string
  producer_key: string
  evidence_path: string
  expected_revision: number
}

export interface FactRevoke {
  reason: string
  expected_revision: number
}

export interface FileBrief {
  id: number
  name: string
  folder_id?: number | null
  size: number
  kind: string
}

export interface FileCreate {
  name?: string | null
  path?: string | null
  folder_id?: number | null
  text?: string
  pinned?: boolean
  tag_ids?: number[]
}

export interface FileDuplicate {
  name?: string | null
  folder_id?: number | null
}

export interface FilePage {
  items: FileRead[]
  total: number
  offset: number
  limit: number
}

export interface FilePreview {
  id: number
  kind: string
  mime: string
  size: number
  encoding: 'utf-8' | 'base64'
  text?: string | null
  data?: string | null
  offset: number
  length: number
  truncated: boolean
}

export interface FileRead {
  id: number
  folder_id?: number | null
  note_id?: number | null
  name: string
  extension: string
  mime: string
  kind: 'markdown' | 'text' | 'image' | 'pdf' | 'archive' | 'executable' | 'binary'
  size: number
  sha256: string
  revision: number
  version: number
  flags?: string[]
  quarantined?: boolean
  editable?: boolean
  state?: 'active' | 'archived' | 'trashed'
  source: string
  origin?: string | null
  pinned?: boolean
  tag_ids?: number[]
  actor: 'user' | 'agent'
  agent_id?: number | null
  creator: 'user' | 'agent'
  creator_agent_id?: number | null
  archived_at?: string | null
  trashed_at?: string | null
  created_at?: string | null
  updated_at?: string | null
}

export interface FileRevisionRead {
  id: number
  file_id: number
  number: number
  size: number
  sha256?: string | null
  mime: string
  message?: string | null
  actor: string
  agent_id?: number | null
  current?: boolean
  note_revision?: boolean
  created_at: string
}

export interface FileTextRead {
  id: number
  name: string
  mime: string
  version: number
  revision: number
  note_id?: number | null
  text: string
  offset: number
  length: number
  total_chars: number
  truncated: boolean
}

export interface FileTextWrite {
  text: string
  expected_version?: number | null
  message?: string | null
}

export interface FileUpdate {
  name?: string | null
  folder_id?: number | null
  pinned?: boolean | null
  tag_ids?: number[] | null
}

export interface FileVerify {
  id: number
  expected: string
  actual: string
  ok: boolean
}

export interface FindingBatch {
  ids: number[]
  status?: FindingStatus | null
  severity?: Severity | null
  assignee?: string | null
}

export interface FindingBatchResult {
  updated: number
}

export interface FindingCommit {
  target_id?: number | null
  scan_id?: number | null
  goal?: string | null
  conversation_id?: number | null
}

export interface FindingCreate {
  target_id: number
  title: string
  severity?: Severity
  description?: string | null
  affected_url?: string | null
  affected_parameter?: string | null
  poc?: string | null
  remediation?: string | null
  cvss_score?: string | null
  cvss_vector?: string | null
  cwe_id?: string | null
  cve_id?: string | null
  severity_rationale?: string | null
  confidence?: 'tentative' | 'firm' | 'certain'
}

export interface FindingEventRead {
  id: number
  finding_id: number
  field: 'status' | 'severity' | 'cvss' | 'rationale' | 'assignee' | 'duplicate' | 'confidence' | 'due' | 'risk' | 'retest'
  before?: string | null
  after?: string | null
  actor: string
  created_at?: string | null
}

export interface FindingImport {
  format: 'json' | 'csv' | 'sarif' | 'nuclei' | 'zap' | 'dependencies' | 'sbom'
  content: string
  target_id?: number | null
  dry_run?: boolean
}

export interface FindingImportResult {
  rows: number
  valid: number
  created: number
  existing: number
  errors?: ImportRowError[]
  error_count?: number
  preview?: app__schemas__finding_transfer__ImportPreview[]
  fresh?: app__schemas__finding_transfer__ImportPreview[]
  fresh_by_severity?: Record<string, number>
  notes?: string[]
  dry_run: boolean
}

export interface FindingLive {
  id: number
  exists: boolean
  title?: string
  severity?: string
  status?: string
  confidence?: string
  cvss_score?: string | null
}

export interface FindingMerge {
  into_id: number
}

export interface FindingRead {
  id: number
  target_id: number
  target_identifier?: string | null
  scan_id?: number | null
  signature_id?: number | null
  title: string
  severity: Severity
  status: FindingStatus
  description?: string | null
  affected_url?: string | null
  affected_parameter?: string | null
  poc?: string | null
  remediation?: string | null
  evidence?: Record<string, unknown> | null
  cvss_score?: string | null
  cvss_vector?: string | null
  cvss_version?: '3.1' | '4.0' | null
  cvss_source?: 'computed' | 'provided' | null
  severity_rationale?: string | null
  assignee?: string | null
  source?: string
  confidence?: string
  app_version?: string | null
  external_report_id?: number | null
  scope_version?: number | null
  scope_rules?: Record<string, unknown> | null
  scope_in?: boolean | null
  is_duplicate?: boolean
  duplicate_of_id?: number | null
  cwe_id?: string | null
  cve_id?: string | null
  bounty_amount?: number | null
  reported_at?: string | null
  created_at?: string | null
  updated_at?: string | null
  remediation_due?: string | null
  risk_accepted_reason?: string | null
  risk_accepted_by?: string | null
  risk_accepted_until?: string | null
  risk_accepted_at?: string | null
  risk_accepted: boolean
  overdue: boolean
  standards: StandardRead[]
}

export interface FindingReportLink {
  report_id?: number | null
}

export interface FindingRequestLink {
  flow_id: number
  note?: string | null
}

export interface FindingRequestRead {
  flow_id: number
  note?: string | null
  actor: string
  linked_at?: string | null
  method: string
  url: string
  status_code?: number | null
  captured_at?: string | null
  sha256?: string | null
  intact?: boolean | null
  app_version?: string | null
}

export type FindingStatus = 'suspected' | 'new' | 'triaging' | 'validated' | 'reported' | 'accepted' | 'resolved' | 'duplicate' | 'false_positive' | 'wont_fix' | 'reopened'

export interface FindingUpdate {
  status?: FindingStatus | null
  severity?: Severity | null
  title?: string | null
  description?: string | null
  remediation?: string | null
  poc?: string | null
  bounty_amount?: number | null
  cvss_vector?: string | null
  cvss_score?: string | null
  severity_rationale?: string | null
  assignee?: string | null
  confidence?: 'tentative' | 'firm' | 'certain' | null
  remediation_due?: string | null
}

export interface FipsRead {
  name: string
  passed: boolean
  value: number
  bounds: string
}

export interface FlagRead {
  rule: string
  category: string
  severity: string
  location: string
  line: number
  excerpt: string
}

export interface FlowClearResult {
  deleted: number
  kept?: number
}

export interface FlowDeleteRequest {
  ids: number[]
}

export interface FlowDeleteResult {
  deleted: number
  ids: number[]
  kept?: number[]
}

export interface FlowDetail {
  id: number
  source: FlowSource
  method: string
  scheme: string
  host: string
  port: number
  path: string
  query?: string | null
  status_code?: number | null
  response_size?: number
  mime_type?: string | null
  duration_ms?: number | null
  in_scope: boolean
  error?: string | null
  intercepted?: boolean
  edited?: boolean
  import_batch?: string | null
  session_label?: string | null
  kind?: 'http' | 'websocket'
  websocket?: WsSessionSummary | null
  bookmarked?: boolean
  tag_ids?: number[]
  created_at?: string | null
  note?: string | null
  url: string
  http_version?: string | null
  request_headers?: unknown[][]
  request_body?: MessageBody | null
  response_headers?: unknown[][]
  response_body?: MessageBody | null
}

export type FlowSource = 'proxy' | 'replay' | 'import' | 'intruder' | 'scan'

export interface FlowStats {
  flows: number
  body_bytes: number
  request_body_bytes: number
  response_body_bytes: number
  frame_bytes?: number
  websocket_sessions?: number
  oldest_at?: string | null
  newest_at?: string | null
  by_source: Record<string, number>
  annotated: number
  skipped_by_filter: number
  skipped_by_reason: Record<string, number>
}

export interface FlowSummary {
  id: number
  source: FlowSource
  method: string
  scheme: string
  host: string
  port: number
  path: string
  query?: string | null
  status_code?: number | null
  response_size?: number
  mime_type?: string | null
  duration_ms?: number | null
  in_scope: boolean
  error?: string | null
  intercepted?: boolean
  edited?: boolean
  import_batch?: string | null
  session_label?: string | null
  kind?: 'http' | 'websocket'
  websocket?: WsSessionSummary | null
  bookmarked?: boolean
  tag_ids?: number[]
  created_at?: string | null
}

export interface FolderCreate {
  name: string
  parent_id?: number | null
}

export interface FolderRead {
  id: number
  parent_id?: number | null
  name: string
  note_count?: number
  created_at?: string | null
  updated_at?: string | null
}

export interface FolderUpdate {
  name?: string | null
  parent_id?: number | null
}

export interface FrontierRead {
  plan_id: number
  revision: number
  ready?: ObjectiveBrief[]
}

export interface GateFinding {
  id: number
  title: string
  severity: string
  status: string
}

export interface GateResult {
  passed: boolean
  reasons: string[]
  reopened: GateFinding[]
  blocking: GateFinding[]
  exploited: GateFinding[]
  overdue: number
}

export interface GrantCheck {
  grant: string
  granted: boolean
}

export interface GraphGroup {
  id: string
  label: string
  node_count: number
}

export interface GraphQlImportResult {
  dry_run: boolean
  operations: number
  preview?: string[]
  collection?: CollectionDetail | null
}

export interface GraphRead {
  focus?: string | null
  depth?: number
  nodes: app__schemas__assets__transfer__GraphNode[]
  edges: app__schemas__assets__transfer__GraphEdge[]
  groups: GraphGroup[]
  truncated?: boolean
  omitted_edges?: number
  node_limit: number
}

export interface GraphViewCreate {
  name: string
  state: GraphViewState
}

export interface GraphViewRead {
  id: number
  name: string
  state: GraphViewState
  created_at?: string | null
  updated_at?: string | null
}

export interface GraphViewState {
  type?: string[] | null
  review?: string[] | null
  scope?: string[] | null
  search?: string | null
  focus?: number | null
  focus_label?: string | null
  depth?: number
  include_findings?: boolean
  include_targets?: boolean
  layout?: 'force' | 'grouped' | 'radial'
  highlight?: string | null
}

export interface GraphViewUpdate {
  name?: string | null
  state?: GraphViewState | null
}

export interface HTTPValidationError {
  detail?: ValidationError[]
}

export interface HaltRequest {
  reason?: string | null
}

export interface HarEntrySummary {
  index: number
  method: string
  url: string
  host: string
  status_code?: number | null
  in_scope: boolean
  started_at: string
  duration_ms?: number | null
  request_bytes: number
  response_bytes: number
  mime_type?: string | null
  truncated?: boolean
}

export interface HarHost {
  host: string
  count: number
  in_scope: boolean
}

export interface HarImportResult {
  dry_run: boolean
  entries: number
  valid: number
  skipped: number
  skip_reasons?: Record<string, number>
  skipped_entries?: HarSkipped[]
  in_scope: number
  out_of_scope: number
  imported: number
  hosts?: HarHost[]
  bytes: number
  body_bytes: number
  truncated_bodies: number
  redacted_source?: boolean
  creator?: Record<string, string> | null
  batch?: string | null
  preview?: HarEntrySummary[]
}

export interface HarSkipped {
  index: number
  reason: string
}

export interface HashStep {
  op: 'hash'
  algorithm: 'md5' | 'sha1' | 'sha256' | 'sha512'
}

export interface HeaderInput {
  name: string
  value?: string | null
}

export interface HeaderRead {
  name: string
  hint?: string
}

export interface Hello {
  protocol: string
  client: ClientInfo
  capabilities?: string[]
}

export interface HelloRead {
  agent_id: string
  protocol: string
  granted: Record<string, string[]>
  server_capabilities: string[]
  resume_after: number
  oldest_event_id: number
  heartbeat_seconds: number
  lease_seconds: number
}

export interface HostSummary {
  host: string
  in_scope: boolean
  count: number
  in_scope_count?: number
}

export interface HttpOptions {
  concurrency?: number
  requests_per_second?: number | null
  timeout?: number
  follow_redirects?: boolean
  record_history?: boolean
  headers?: Record<string, unknown>
  session_profile_id?: number | null
}

export interface HypothesisChange {
  action: 'next' | 'drop'
}

export interface HypothesisRead {
  id: number
  statement: string
  because: string
  confirm_if: string
  refute_if: string
  severity: string
  priority: number
  url?: string | null
  causes: (Record<string, unknown>)[]
  basis: (Record<string, unknown>)[]
  evidence: (Record<string, unknown>)[]
  state: 'open' | 'testing' | 'needs_input' | 'checking' | 'confirmed' | 'refuted' | 'inconclusive' | 'dropped'
  reason?: string | null
  question?: string | null
  answer?: string | null
  finding_id?: number | null
  proof?: ProofRead | null
  created_at?: string | null
}

export interface ImportPreviewRequest {
  content?: string | null
  content_base64?: string | null
  format?: 'txt' | 'csv' | 'json'
  separator?: 'newline' | 'comma' | 'semicolon' | 'tab' | 'null' | 'custom' | null
  delimiter?: string | null
  encoding?: string
  csv_column?: number | string | null
  csv_header?: boolean
  trim?: boolean
  drop_empty?: boolean
  dedupe?: boolean
  origin?: 'file' | 'clipboard' | 'manual'
  filename?: string | null
  collection_id?: number | null
  preview_items?: number
}

export interface ImportPreviewRow {
  row?: number | null
  type: string
  value: string
  key: string
  exists: boolean
}

export interface ImportRequest {
  format: 'csv' | 'json' | 'openapi' | 'graphql' | 'dns' | 'nmap'
  content: string
  dry_run?: boolean
  review?: string | null
  base_url?: string | null
}

export interface ImportRowError {
  row: number
  reason: string
}

export interface ImportTarget {
  content?: string | null
  content_base64?: string | null
  format?: 'txt' | 'csv' | 'json'
  separator?: 'newline' | 'comma' | 'semicolon' | 'tab' | 'null' | 'custom' | null
  delimiter?: string | null
  encoding?: string
  csv_column?: number | string | null
  csv_header?: boolean
  trim?: boolean
  drop_empty?: boolean
  dedupe?: boolean
  origin?: 'file' | 'clipboard' | 'manual'
  filename?: string | null
  mode?: 'append' | 'replace'
}

export interface ImportedTemplate {
  id: string
  name: string
  severity: string
  state: 'new' | 'changed' | 'unchanged'
  requests: number
  quiet: boolean
}

export interface InboxItem {
  program_id: number
  program_name: string
  handle: string
  in_use?: boolean
  pending_review?: boolean
  snapshot: app__schemas__bounty__SnapshotRead
}

export interface InboxSeen {
  snapshot_ids: number[]
}

export interface IndexRange {
  start: number
  end: number
}

export interface IntegrationPlace {
  id: string
  name: string
  private?: boolean
  member?: boolean
}

export interface IntegrationQuestionRead {
  id: number
  kind: 'slack' | 'linear'
  state: 'answering' | 'answered' | 'refused' | 'failed'
  place_name: string
  asker: string
  private: boolean
  question: string
  answer?: string | null
  reason?: string | null
  finding_ids?: number[]
  conversation_id?: number | null
  created_at: string
  answered_at?: string | null
}

export interface IntegrationRead {
  kind: 'slack' | 'linear'
  state: 'not_connected' | 'paused' | 'needs_places' | 'needs_model' | 'connecting' | 'listening' | 'error'
  connected?: boolean
  paused?: boolean
  account?: string | null
  acts_as?: string | null
  token_hint?: string | null
  places?: IntegrationPlace[]
  default_place_id?: string | null
  provider_id?: number | null
  link_base_url?: string | null
  error?: string | null
  error_code?: 'token_rejected' | 'missing_scope' | 'network' | 'rate_limited' | 'other' | null
  connected_at?: string | null
  last_question_at?: string | null
}

export interface IntegrationSetup {
  kind: 'slack' | 'linear'
  create_url: string
  scopes: string[]
  manifest?: string | null
  app_token_scope?: string | null
  command?: string | null
  priorities?: Record<string, number>
}

export interface IntegrationTest {
  ok: boolean
  message: string
  error_code?: 'token_rejected' | 'missing_scope' | 'network' | 'rate_limited' | 'other' | null
}

export interface IntegrationUpdate {
  place_ids?: string[] | null
  default_place_id?: string | null
  provider_id?: number | null
  paused?: boolean | null
  link_base_url?: string | null
}

export interface InterceptEdit {
  method?: string | null
  url?: string | null
  status_code?: number | null
  reason?: string | null
  headers?: unknown[][] | null
  body?: string | null
  body_encoding?: 'utf-8' | 'base64'
}

export interface InterceptItemDetail {
  id: number
  direction: 'request' | 'response'
  method: string
  url: string
  scheme: string
  host: string
  port: number
  in_scope: boolean
  status_code?: number | null
  body_size: number
  body_editable: boolean
  created_at: string
  expires_at: string
  http_version?: string | null
  reason?: string | null
  headers?: unknown[][]
  body?: MessageBody | null
  raw_body?: RawBody | null
  request_headers?: unknown[][]
  request_body?: MessageBody | null
}

export interface InterceptItemSummary {
  id: number
  direction: 'request' | 'response'
  method: string
  url: string
  scheme: string
  host: string
  port: number
  in_scope: boolean
  status_code?: number | null
  body_size: number
  body_editable: boolean
  created_at: string
  expires_at: string
}

export interface InterceptReleaseResult {
  released: number
}

export interface InterceptReleased {
  id: number
  direction: 'request' | 'response'
  decision: 'forward' | 'drop'
  reason: 'user' | 'release' | 'disabled' | 'timeout' | 'stopped' | 'cancelled'
  edited: boolean
}

export interface InterceptRuleOutcome {
  index: number
  id: string
  action: 'include' | 'exclude'
  applies: boolean
  matched: boolean
}

export interface InterceptRuleRead {
  id: string
  enabled: boolean
  action: 'include' | 'exclude'
  target: 'request' | 'response' | 'both'
  field: 'host' | 'method' | 'path' | 'url' | 'query' | 'header' | 'status' | 'mime' | 'body'
  header_name?: string | null
  operator: 'equals' | 'contains' | 'starts_with' | 'ends_with' | 'wildcard' | 'regex'
  value: string
  negate: boolean
  note?: string | null
}

export interface InterceptRuleSample {
  direction?: 'request' | 'response' | null
  method: string
  url: string
  headers?: unknown[][]
  status_code?: number | null
  mime?: string | null
  body?: string | null
  body_encoding?: 'utf-8' | 'base64'
}

export interface InterceptRuleSpec {
  id?: string | null
  enabled?: boolean
  action: 'include' | 'exclude'
  target: 'request' | 'response' | 'both'
  field: 'host' | 'method' | 'path' | 'url' | 'query' | 'header' | 'status' | 'mime' | 'body'
  header_name?: string | null
  operator: 'equals' | 'contains' | 'starts_with' | 'ends_with' | 'wildcard' | 'regex'
  value: string
  negate?: boolean
  note?: string | null
}

export interface InterceptRuleTest {
  rule?: InterceptRuleSpec | null
  rules?: InterceptRuleSpec[] | null
  sample: InterceptRuleSample
}

export interface InterceptRuleTestResult {
  direction: 'request' | 'response'
  held: boolean
  verdict: 'no_include_rules' | 'included' | 'not_included' | 'excluded'
  results?: InterceptRuleOutcome[]
}

export interface InterceptRulesUpdate {
  rules: InterceptRuleSpec[]
}

export interface InterceptState {
  enabled: boolean
  requests: boolean
  responses: boolean
  in_scope_only: boolean
  block_out_of_scope?: boolean
  timeout: number
  rules?: InterceptRuleRead[]
  held?: InterceptItemSummary[]
}

export interface InterceptUpdate {
  enabled?: boolean | null
  requests?: boolean | null
  responses?: boolean | null
  in_scope_only?: boolean | null
  block_out_of_scope?: boolean | null
}

export interface IntrospectRequest {
  url: string
}

export interface IntrospectResult {
  flow_id: number
  status_code?: number | null
  imported?: app__schemas__assets__transfer__ImportResult | null
  reason?: string | null
}

export interface IntruderSettings {
  agents?: 'allowed' | 'preview'
}

export interface ItemAppend {
  text?: string | null
  items?: string[] | null
  source?: ItemSourceInput
  before_id?: number | null
}

export interface ItemBatchEdit {
  items: ItemEdit[]
}

export interface ItemChange {
  affected: number
  collection: CollectionRead
}

export interface ItemEdit {
  id: number
  value: string
}

export interface ItemInput {
  name: string
  raw?: string
  scheme?: 'http' | 'https'
  host?: string | null
  port?: number | null
  settings?: TabSettings
  note?: string | null
}

export interface ItemPage {
  collection_id: number
  item_count: number
  start: number
  items: ItemRead[]
  next_cursor?: string | null
}

export interface ItemRead {
  id: number
  collection_id: number
  position: number
  value: string
  size: number
  source: ItemSourceRead
  actor: PayloadActor
  created_at?: string | null
  updated_at?: string | null
}

export interface ItemSelection {
  ids?: number[]
  ranges?: IndexRange[]
  all?: boolean
}

export interface ItemSourceInput {
  kind?: 'manual' | 'clipboard' | 'flow'
  id?: number | null
  part?: 'request' | 'response' | 'url' | 'request_headers' | 'request_body' | 'response_headers' | 'response_body' | null
}

export interface ItemSourceRead {
  kind: PayloadSource
  ref?: string | null
  flow_id?: number | null
  part?: string | null
}

export interface LastTest {
  at: string | null
  ok: boolean | null
  code: string | null
  message: string | null
}

export interface LauncherRead {
  python: string
  script: string
  base_url: string
  platform: string
  container: boolean
  wsl_distro?: string | null
}

export interface LengthMatcher {
  kind: 'length'
  id?: string | null
  min?: number | null
  max?: number | null
  negate?: boolean
}

export interface LinearConnect {
  api_key: string
  provider_id?: number | null
  confirm_sharing?: boolean
}

export interface LinearIssueCreate {
  finding_id: number
  team_id: string
  title: string
  description: string
  priority?: number
}

export interface LinearIssueDraft {
  finding_id: number
  team_id: string
  title: string
  description: string
  priority: number
  existing?: TicketRead[]
}

export type LinkKind = 'flow' | 'target' | 'finding' | 'scan' | 'asset' | 'note' | 'payloads' | 'attack' | 'repeater' | 'comparison' | 'file'

export interface ListSourceSpec {
  kind: 'list'
  values: string[]
}

export interface LoginApply {
  name: string
  template: string
}

export interface LoginDraft {
  flow_ids: number[]
}

export interface LoginExtract {
  name: string
  source: 'header' | 'json' | 'regex'
  expr: string
}

export interface LoginRead {
  profile_id: number
  recipe?: LoginRecipe | null
  secrets?: SecretRead[]
  unresolved?: string[]
  login_ran_at?: string | null
}

export interface LoginRecipe {
  steps: LoginStep[]
  apply?: LoginApply[]
  refresh_minutes?: number | null
}

export interface LoginRunRead {
  ok: boolean
  steps: LoginStepResult[]
  profile: SessionProfileRead
}

export interface LoginStep {
  name?: string | null
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH'
  url: string
  headers?: string[][]
  body?: string | null
  extract?: LoginExtract[]
  expect_status?: number | null
}

export interface LoginStepResult {
  name: string
  flow_id?: number | null
  status?: number | null
  extracted?: string[]
  error?: string | null
}

export interface LoginUpdate {
  recipe?: LoginRecipe | null
  secrets?: SecretInput[]
}

export interface ManualEngagement {
  name: string
  url?: string | null
  policy?: string | null
  scope: string
  authorization: Authorization
}

export interface ManualEngagementUpdate {
  name?: string | null
  url?: string | null
  policy?: string | null
  scope?: string | null
  authorization?: Authorization | null
}

export interface MarkRead {
  ids?: number[] | null
}

export interface McpRedactionPolicy {
  mode?: 'redact' | 'reveal'
  allow_reveal_argument?: boolean
}

export interface McpSwitchRead {
  enabled: boolean
  launcher: LauncherRead
}

export interface McpSwitchUpdate {
  enabled: boolean
}

export interface MessageAck {
  message_ids: number[]
}

export interface MessageAcked {
  delivered: number[]
}

export interface MessageBody {
  encoding: 'utf-8' | 'base64'
  content: string
  size: number
  truncated: boolean
  mime?: string | null
  kind?: 'text' | 'image' | 'binary' | null
  content_encoding?: string | null
  decoded?: boolean
  decoded_truncated?: boolean
}

export interface MessageCreate {
  type?: MessageType
  content?: string
  refs?: Ref[]
  task_id?: number | null
  streaming?: boolean
  share_sensitive?: boolean
}

export interface MessageEdit {
  content: string
}

export interface MessageFail {
  reason?: string
}

export interface MessageFinalize {
  content?: string | null
}

export interface MessagePage {
  items: MessageRead[]
  next_after_seq: number
}

export interface MessageRead {
  id: number
  conversation_id: number
  seq: number
  sender: Participant
  type: string
  content: string
  refs: (Record<string, unknown>)[]
  task_id: number | null
  delivery: Delivery
  failed_reason: string | null
  streaming: boolean
  share_sensitive?: boolean
  attempts: number
  created_at: string | null
  delivered_at: string | null
  failed_at: string | null
  completed_at: string | null
}

export type MessageType = 'text' | 'tool_call' | 'tool_result' | 'progress' | 'error' | 'approval_request' | 'approval_response' | 'attachment' | 'reasoning'

export interface ModelRead {
  id: string
  label: string
  context_limit?: number | null
}

export interface NormalizeRequest {
  selection?: ItemSelection | null
  trim?: boolean
  drop_empty?: boolean
  dedupe?: boolean
}

export interface NoteCreate {
  title?: string | null
  body?: string | null
  folder_id?: number | null
  pinned?: boolean
  template?: NoteTemplate | null
  tag_ids?: number[]
}

export interface NoteGraph {
  nodes: app__schemas__notes__note__GraphNode[]
  edges: app__schemas__notes__note__GraphEdge[]
  truncated?: boolean
}

export interface NoteLinkRead {
  kind: LinkKind
  id: number
  label: string
  exists: boolean
  alias?: string | null
}

export interface NotePage {
  items: NoteSummary[]
  next_cursor?: string | null
}

export interface NoteRead {
  id: number
  folder_id?: number | null
  title: string
  excerpt?: string
  pinned: boolean
  template?: NoteTemplate | null
  actor: string
  tag_ids?: number[]
  size: number
  tasks_total: number
  tasks_done: number
  link_count?: number
  created_at?: string | null
  updated_at?: string | null
  archived_at?: string | null
  body: string
  file_id?: number | null
  links?: NoteLinkRead[]
  backlinks?: NoteRef[]
  revision_count?: number
}

export interface NoteRef {
  id: number
  title: string
  archived_at?: string | null
}

export interface NoteSummary {
  id: number
  folder_id?: number | null
  title: string
  excerpt?: string
  pinned: boolean
  template?: NoteTemplate | null
  actor: string
  tag_ids?: number[]
  size: number
  tasks_total: number
  tasks_done: number
  link_count?: number
  created_at?: string | null
  updated_at?: string | null
  archived_at?: string | null
}

export type NoteTemplate = 'journal' | 'hypothesis' | 'checklist' | 'timeline' | 'finding'

export interface NoteUpdate {
  title?: string | null
  body?: string | null
  folder_id?: number | null
  pinned?: boolean | null
  template?: NoteTemplate | null
  tag_ids?: number[] | null
  base_updated_at?: string | null
  resolve_conflict?: boolean
}

export interface NotificationRead {
  id: number
  kind: string
  title: string
  body?: string | null
  link?: string | null
  count?: number
  created_at?: string | null
  updated_at?: string | null
  read_at?: string | null
}

export interface NullSourceSpec {
  kind: 'null'
  count: number
}

export interface NumberSourceSpec {
  kind: 'numbers'
  start: number
  stop: number
  step?: number
  format?: string
}

export interface ObjectiveBrief {
  objective: string
  title: string
  phase?: string | null
  priority?: number
  inputs?: Record<string, string>
  produces?: string[]
  outcomes?: string[]
  evidence_required_for?: string[]
  note?: string | null
}

export interface ObjectiveRead {
  key: string
  title: string
  phase?: string | null
  priority?: number
  parent_key?: string | null
  blocked_by?: string[]
  any_of?: string[][]
  required_fact_ids?: string[]
  produces_fact_ids?: string[]
  status: Status
  outcome?: Outcome | null
  severity?: string | null
  evidence_path?: string | null
  blocked_reason?: string | null
}

export interface ObjectiveSpec {
  key: string
  title: string
  prereqs?: PrereqsSpec
  produces_fact_ids?: string[]
  parent_key?: string | null
  phase?: string | null
  priority?: number
}

export interface ObjectiveUpdate {
  status: Status
  outcome?: Outcome | null
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info' | null
  evidence_path?: string | null
  blocked_reason?: string | null
  expected_revision: number
}

export interface ObservationExample {
  flow_id: number
  path: string
  evidence: string
}

export interface ObservationFinding {
  finding_id: number
  title: string
}

export interface ObservationPage {
  items: app__schemas__assets__asset__ObservationRead[]
  next_cursor?: string | null
}

export interface ObservationPick {
  kind: string
  host: string
}

export interface ObservationsRead {
  read: number
  items: app__schemas__observation__ObservationRead[]
  tokens: number[]
}

export interface OobAddress {
  url?: string | null
}

export interface OobInteractionRead {
  protocol: string
  method: string
  path: string
  headers: string[][]
  body: string
  remote: string
  at: string
}

export interface OobStatus {
  available: boolean
  base_url?: string | null
  saved?: boolean
  local_url?: string | null
}

export interface OobTokenCreate {
  label?: string
}

export interface OobTokenDetail {
  token: string
  url: string
  label: string
  created_at: string
  interactions: number
  last_at?: string | null
  items: OobInteractionRead[]
}

export interface OobTokenRead {
  token: string
  url: string
  label: string
  created_at: string
  interactions: number
  last_at?: string | null
}

export interface OpenApiImportResult {
  dry_run: boolean
  operations: number
  preview?: string[]
  collection?: CollectionDetail | null
}

export type Outcome = 'finding' | 'no-finding' | 'objective-met'

export interface OverviewRow {
  program_id: number
  program_name: string
  provider: string
  submissions: string
  last_activity?: string | null
  findings?: Record<string, number>
  drafts?: Record<string, number>
  notes?: string | null
}

export interface Participant {
  kind: 'user' | 'agent' | 'provider' | 'system'
  agent_id?: string | null
}

export type PayloadActor = 'user' | 'agent'

export interface PayloadSetSpec {
  position?: string | null
  source: CollectionSourceSpec | ListSourceSpec | NumberSourceSpec | NullSourceSpec
  processing?: (AffixStep | ReplaceStep | UrlEncodeStep | PlainStep | CaseStep | HashStep)[]
}

export type PayloadSource = 'manual' | 'clipboard' | 'import' | 'flow'

export interface PeerRead {
  kind: string
  id: number
  label: string
  type?: string | null
  missing?: boolean
}

export type Permission = 'reports.read' | 'flows.import' | 'bodies.read' | 'findings.send'

export interface PermissionModel {
  applicable: Record<string, string[]>
  presets: PresetRead[]
  default_preset: string
  hard_rules: string[]
}

export interface PlainStep {
  op: 'url_decode' | 'base64_encode' | 'base64_decode' | 'hex_encode' | 'hex_decode'
}

export interface PlanCommit {
  objectives: ObjectiveSpec[]
  goal?: string | null
  conversation_id?: number | null
  target_id?: number | null
  expected_revision?: number | null
}

export interface PlanRead {
  id: number
  conversation_id?: number | null
  target_id?: number | null
  goal?: string | null
  status: string
  revision: number
  created_at?: string | null
  updated_at?: string | null
  objectives?: ObjectiveRead[]
  facts?: FactRead[]
  ready?: string[]
}

export interface PlanStep {
  title: string
  state?: 'pending' | 'running' | 'done' | 'skipped' | 'failed'
}

export type PlatformType = 'hackerone' | 'bugcrowd' | 'intigriti' | 'yeswehack' | 'custom'

export interface PlaybookCommit {
  playbook: string
  goal?: string | null
  conversation_id?: number | null
  target_id?: number | null
}

export interface PlaybookRead {
  id: string
  title: string
  description: string
  objective_count: number
  phases?: string[]
}

export interface PluginContribution {
  plugin: string
  plugin_name: string
  kind: 'report_format' | 'importer' | 'renderer' | 'service_adapter'
  id: string
  label: string
  extension?: string | null
  media_type?: string | null
  extensions?: string[]
  media_types?: string[]
  auth?: string | null
}

export interface PluginEnable {
  permissions: Permission[]
}

export interface PluginPermission {
  id: Permission
  description: string
  granted: boolean
}

export interface PluginPolicy {
  require_signed?: boolean
}

export interface PluginRead {
  id: number
  plugin_id: string
  name: string
  version: string
  previous_version?: string | null
  description?: string
  author?: string
  license?: string
  homepage?: string | null
  sdk: number
  digest: string
  size: number
  enabled: boolean
  disabled_reason?: string | null
  pinned: boolean
  permissions: PluginPermission[]
  contributions: PluginContribution[]
  failures: number
  last_error?: string | null
  last_error_at?: string | null
  last_used_at?: string | null
  installed_at: string
  signed_by?: string | null
  signer_key?: string | null
  updated_at: string
}

export interface PluginRenderRead {
  text: string
  masked: boolean
}

export interface PluginUpdate {
  pinned: boolean
}

export interface PolicyVersion {
  id: number
  program_id: number
  text: string
  checksum: string
  fetched_at: string
}

export interface PollRead {
  events: app__schemas__bridge__events__EventRead[]
  cursor: number
  reset?: boolean
}

export interface PortScanRequest {
  hosts?: string[] | null
}

export interface PortScanResult {
  scanned: string[]
  open: number
  ports: number
  skipped: PortSkip[]
  imported?: app__schemas__assets__transfer__ImportResult | null
}

export interface PortSkip {
  host: string
  reason: string
}

export interface PositionsPreview {
  text: string
  positions: app__schemas__intruder__attack__PositionRead[]
  suggestions: Suggestion[]
  auto: string
}

export interface PositionsRequest {
  template: string
}

export interface PostmanImportResult {
  dry_run: boolean
  requests: number
  preview?: string[]
  collection?: CollectionDetail | null
}

export interface PrereqsSpec {
  blocked_by?: string[]
  any_of?: string[][]
  required_fact_ids?: string[]
}

export interface PresetCatalog {
  presets: (Record<string, unknown>)[]
  grant_presets: (Record<string, unknown>)[]
}

export interface PresetRead {
  key: string
  label: string
  description: string
  grants: Record<string, string[]>
}

export interface PreviewRef {
  kind: string
  id: string
  sensitive: boolean
  visible: boolean
}

export interface PreviewRequest {
  conversation_id?: number | null
  refs?: (Record<string, unknown>)[]
  share_context?: boolean
}

export interface ProbeAnswer {
  host: string
  url: string
  status: number
}

export interface ProbeRequest {
  hosts?: string[] | null
}

export interface ProbeResult {
  answered: ProbeAnswer[]
  failed: PortSkip[]
  synced: app__schemas__assets__transfer__SyncResult
}

export interface ProfileCheck {
  method?: 'GET' | 'HEAD' | 'POST'
  url: string
  expect_status?: number | null
  expect_text?: string | null
}

export interface ProgramDetail {
  id: number
  account_id: number
  provider: string
  provider_id: string
  handle: string
  name: string
  url: string
  visibility: string
  submissions: string
  offers_bounties?: boolean | null
  currency?: string | null
  listed?: boolean
  watched?: boolean
  in_use?: boolean
  fetched_at?: string | null
  scope_fetched_at?: string | null
  scope_items?: number
  pending_review?: boolean
  started_at?: string | null
  triage_active?: boolean | null
  fast_payments?: boolean | null
  safe_harbor?: boolean | null
  open_scope?: boolean | null
  bounty_splitting?: boolean | null
  my_reports?: number | null
  my_valid_reports?: number | null
  my_earned?: number | null
  asset_types?: string[]
  scope_changed_at?: string | null
  has_picture?: boolean
  policy?: string | null
  raw?: Record<string, unknown>
  notes?: string | null
  weaknesses?: (Record<string, unknown>)[]
  exclusions?: (Record<string, unknown>)[]
}

export interface ProgramPage {
  items: ProgramRead[]
  total: number
}

export interface ProgramRead {
  id: number
  account_id: number
  provider: string
  provider_id: string
  handle: string
  name: string
  url: string
  visibility: string
  submissions: string
  offers_bounties?: boolean | null
  currency?: string | null
  listed?: boolean
  watched?: boolean
  in_use?: boolean
  fetched_at?: string | null
  scope_fetched_at?: string | null
  scope_items?: number
  pending_review?: boolean
  started_at?: string | null
  triage_active?: boolean | null
  fast_payments?: boolean | null
  safe_harbor?: boolean | null
  open_scope?: boolean | null
  bounty_splitting?: boolean | null
  my_reports?: number | null
  my_valid_reports?: number | null
  my_earned?: number | null
  asset_types?: string[]
  scope_changed_at?: string | null
  has_picture?: boolean
}

export interface ProgramScopeItem {
  program_id: number
  program: string
  snapshot_id: number
  identifier: string
  asset_type: string
  in_scope: boolean
  bounty?: boolean | null
  max_severity?: string | null
  instruction?: string | null
}

export interface ProgramUpdate {
  watched?: boolean | null
  notes?: string | null
}

export interface ProgramViewCreate {
  name: string
  query: ProgramViewQuery
  pinned?: boolean
}

export interface ProgramViewQuery {
  search?: string | null
  submissions?: 'open' | 'paused' | 'closed' | 'unknown' | null
  bounties?: boolean | null
  watched?: boolean | null
  account_id?: number | null
  visibility?: 'public' | 'private' | 'invited' | 'unknown' | null
  listed?: boolean | null
  in_use?: boolean | null
  reported?: boolean | null
  flags?: ('triage_active' | 'fast_payments' | 'safe_harbor' | 'open_scope')[] | null
  asset_type?: string | null
  changed_days?: number | null
  review?: boolean | null
  sort?: 'name' | 'started' | 'reports' | 'earned' | 'scope' | 'synced' | null
  order?: 'asc' | 'desc' | null
}

export interface ProgramViewRead {
  id: number
  name: string
  query: ProgramViewQuery
  pinned: boolean
  created_at: string
}

export interface ProgramViewUpdate {
  name?: string | null
  query?: ProgramViewQuery | null
  pinned?: boolean | null
}

export interface ProgramWorkspace {
  confirm?: boolean
}

export interface ProgressRead {
  plan_id: number
  total: number
  pending: number
  active: number
  blocked: number
  completed: number
  cancelled: number
  proven: number
  ready?: string[]
  done: boolean
  won: boolean
  stuck: boolean
  state: string
  severity?: string | null
  blockers?: BlockerRead[]
}

export interface ProofRead {
  request: ProofRequestRead
  expect: ExpectCheckRead[]
  control: ProofRequestRead
  steps?: ProofStepRead[]
  matrix?: CheckResultRead[]
  caveats?: string[]
}

export interface ProofRequestRead {
  method: string
  url: string
  headers?: string | null
  body?: string | null
  status_code?: number | null
  account?: string | null
  account_name?: string | null
}

export interface ProofStepRead {
  request: ProofRequestRead
  extractors?: ExtractorRead[]
}

export interface ProviderBrief {
  id: number
  kind: string
  model: string | null
  mode: string
}

export interface ProviderCreate {
  display_name: string
  base_url: string
  mode?: 'remote' | 'local' | null
  local_confirmed?: boolean
  model?: string | null
  context_limit?: number | null
  max_output_tokens?: number | null
  timeout_seconds?: number | null
  price_input_per_mtok?: number | null
  price_output_per_mtok?: number | null
  budget_conversation_tokens?: number | null
  budget_daily_tokens?: number | null
  enabled?: boolean | null
  kind: 'openai' | 'anthropic' | 'deepseek' | 'gemini' | 'openai_compatible' | 'ollama' | 'lmstudio'
  secret?: string | null
}

export interface ProviderGrantsUpdate {
  preset?: string | null
  grants?: Record<string, string[]> | null
  auto_approve?: string[] | null
}

export interface ProviderKey {
  key?: string | null
}

export interface ProviderLookup {
  provider: string
  domain: string
}

export interface ProviderUpdate {
  display_name?: string | null
  base_url?: string | null
  mode?: 'remote' | 'local' | null
  local_confirmed?: boolean
  model?: string | null
  context_limit?: number | null
  max_output_tokens?: number | null
  timeout_seconds?: number | null
  price_input_per_mtok?: number | null
  price_output_per_mtok?: number | null
  budget_conversation_tokens?: number | null
  budget_daily_tokens?: number | null
  enabled?: boolean | null
}

export interface ProxyCaInfo {
  subject: string
  fingerprint: string
  not_before: string
  not_after: string
  has_key_identifier: boolean
  renew?: string | null
}

export interface ProxyInterface {
  address: string
  label: string
}

export interface ProxyListenSettings {
  host: string
  port: number
  configurable: boolean
  exposed: boolean
  interfaces: ProxyInterface[]
  advertise_host?: string | null
  advertise_port?: number | null
  proxy_user?: string | null
  proxy_password?: string | null
}

export interface ProxyListenUpdate {
  host: string
  port: number
}

export interface ProxyProtocols {
  http2?: boolean
}

export interface ProxyStatus {
  running: boolean
  host: string
  port: number
  bind_host: string
  bind_port: number
  ca_cert_url: string
  error?: string | null
  intercepting?: boolean
  held?: number
  skipped?: number
  session_label?: string | null
}

export interface PruneRequest {
  dry_run?: boolean
  limits?: RetentionLimits | null
}

export interface PruneResult {
  dry_run: boolean
  deleted: number
  bytes: number
  by_reason: Record<string, number>
  annotated_kept: number
  remaining_flows: number
  remaining_bytes: number
  limits: RetentionLimits
}

export interface PublisherCreate {
  name: string
  public_key: string
}

export interface PublisherRead {
  id: number
  name: string
  fingerprint: string
  public_key: string
  added_at: string
}

export interface QuietHours {
  until?: string | null
  daily?: DailyWindow | null
}

export interface QuotaRead {
  max_requests: number
  max_rate?: number | null
  agent: boolean
}

export interface RawBody {
  encoding: 'utf-8' | 'base64'
  content: string
  size: number
}

export interface RecentCve {
  cve_id: string
  published: string
  severity?: string | null
  score?: number | null
  cvss_version?: string | null
  summary: string
  exploited: boolean
  epss?: number | null
  technologies: string[]
}

export interface RecentCves {
  as_of?: string | null
  last_7_days: number
  last_30_days: number
  matching: number
  without_product: number
  items: RecentCve[]
}

export interface RecheckOutcome {
  step: 'ports' | 'certificates' | 'probe' | 'websockets'
  done?: number
  skipped?: string[]
  error?: string | null
}

export interface RecheckPlan {
  every_hours?: number
  steps?: ('ports' | 'certificates' | 'probe' | 'websockets')[]
}

export interface RecheckRead {
  every_hours?: number
  steps?: ('ports' | 'certificates' | 'probe' | 'websockets')[]
  next_run_at?: string | null
  last_run?: RecheckRun | null
}

export interface RecheckRun {
  started_at: string
  trigger: 'schedule' | 'manual'
  created?: number
  outcomes?: RecheckOutcome[]
}

export interface ReconCheck {
  id: string
  title: string
  state: 'ok' | 'info' | 'warn' | 'bad' | 'unknown'
  text?: string
  severity?: string
  cwe?: string | null
  fix?: string | null
  url?: string | null
  suspected?: boolean
  finding_id?: number | null
}

export interface ReconCreate {
  host: string
  active?: boolean
}

export interface ReconFindingCreate {
  check: string
}

export interface ReconFindingRead {
  finding_id: number
  title: string
}

export interface ReconRead {
  id: number
  host: string
  port?: number | null
  active: boolean
  status: 'running' | 'completed' | 'cancelled' | 'stopped' | 'failed'
  actor: string
  steps: ReconStep[]
  issues?: number
  title?: string | null
  subdomains?: number
  error?: string | null
  created_at: string
  finished_at?: string | null
  result: Record<string, unknown>
  checks: ReconCheck[]
}

export interface ReconStep {
  name: string
  active: boolean
  state: 'waiting' | 'running' | 'done' | 'skipped' | 'failed' | 'stopped'
  note?: string | null
}

export interface ReconSummary {
  id: number
  host: string
  port?: number | null
  active: boolean
  status: 'running' | 'completed' | 'cancelled' | 'stopped' | 'failed'
  actor: string
  steps: ReconStep[]
  issues?: number
  title?: string | null
  subdomains?: number
  error?: string | null
  created_at: string
  finished_at?: string | null
}

export interface RedactedCopyRead {
  file: FileRead
  original_id: number
  original_sha256: string
  changed: boolean
}

export interface RedactionSettings {
  mcp: McpRedactionPolicy
  export: ExportRedactionPolicy
}

export interface RedactionSettingsUpdate {
  mcp?: McpRedactionPolicy | null
  export?: ExportRedactionPolicy | null
}

export interface Ref {
  kind: string
  id: number | string
  revision_id?: number | null
}

export interface ReferenceCheck {
  texts: string[]
}

export interface ReferenceRead {
  kind: string
  id: string
  label?: string | null
  exists?: boolean | null
  visible?: boolean
}

export interface ReferenceResults {
  results: NoteLinkRead[][]
}

export interface RefusedExample {
  path: string
  detail?: string
}

export interface RefusedTemplates {
  reason: string
  count: number
  examples?: RefusedExample[]
}

export interface RelationRead {
  id: number
  relation: string
  direction: string
  peer: PeerRead
  origin: string
  sources?: Record<string, number>
  confidence: number
  observation_count: number
  first_seen_at: string
  last_seen_at: string
  details?: Record<string, unknown>
}

export interface RemediationRead {
  resolved: number
  open: number
  percent?: number | null
  median_days?: number | null
}

export type RenderFormat = 'markdown' | 'html' | 'docx'

export interface RenderRead {
  format: RenderFormat
  view: ReportView
  content: string
  checksum: string
  size: number
}

export interface ReplaceRuleRead {
  id: string
  enabled: boolean
  target: 'request' | 'response'
  part: 'first_line' | 'header' | 'body'
  match: string
  replace: string
  regex: boolean
  in_scope_only: boolean
  comment: string
}

export interface ReplaceRuleSpec {
  id?: string | null
  enabled?: boolean
  target: 'request' | 'response'
  part: 'first_line' | 'header' | 'body'
  match?: string
  replace?: string
  regex?: boolean
  in_scope_only?: boolean
  comment?: string
}

export interface ReplaceRulesState {
  rules: ReplaceRuleRead[]
}

export interface ReplaceRulesTest {
  rules?: ReplaceRuleSpec[] | null
  in_scope?: boolean
  sample: InterceptRuleSample
}

export interface ReplaceRulesTestResult {
  changed: boolean
  first_line: string
  headers: string[][]
  body: string
}

export interface ReplaceRulesUpdate {
  rules?: ReplaceRuleSpec[]
}

export interface ReplaceStep {
  op: 'replace'
  find: string
  replace?: string
  regex?: boolean
}

export interface ReplayRequest {
  method: string
  url: string
  headers?: unknown[][]
  body?: string | null
  timeout?: number
  follow_redirects?: boolean
}

export interface ReportCreate {
  title?: string | null
  template?: ReportTemplate
  audience?: ReportView | null
  finding_ids?: number[]
  note_ids?: number[]
  evidence?: EvidenceChoice[]
  auto_evidence?: boolean
  branding?: Branding
  meta?: ReportMeta
}

export interface ReportMeta {
  client?: string | null
  program?: string | null
  tester?: string | null
  start_date?: string | null
  end_date?: string | null
  version?: string | null
}

export interface ReportRead {
  id: number
  title: string
  template: ReportTemplate
  status: ReportStatus
  audience: ReportView
  actor: string
  locked: boolean
  branding: Branding
  meta: ReportMeta
  section_count?: number
  finding_count?: number
  open_comments?: number
  snapshot_count?: number
  created_at?: string | null
  updated_at?: string | null
  finalized_at?: string | null
  sections?: app__schemas__reports__section__SectionRead[]
}

export type ReportStatus = 'draft' | 'in_review' | 'final'

export interface ReportSummary {
  id: number
  title: string
  template: ReportTemplate
  status: ReportStatus
  audience: ReportView
  actor: string
  locked: boolean
  branding: Branding
  meta: ReportMeta
  section_count?: number
  finding_count?: number
  open_comments?: number
  snapshot_count?: number
  created_at?: string | null
  updated_at?: string | null
  finalized_at?: string | null
}

export interface ReportSyncResult {
  added: number
  state_changes: number
  total: number
}

export type ReportTemplate = 'bug_bounty' | 'pentest' | 'executive' | 'custom'

export interface ReportUpdate {
  title?: string | null
  audience?: ReportView | null
  branding?: Branding | null
  meta?: ReportMeta | null
}

export type ReportView = 'technical' | 'executive'

export interface RepositoryApprove {
  sha256: string
}

export interface RepositoryCreate {
  name: string
  url: string
  sha256?: string | null
}

export interface RepositoryRead {
  id: number
  name: string
  url: string
  pinned_version?: string | null
  pinned_sha256?: string | null
  installed_at?: string | null
  checked_at?: string | null
  status: string
  message?: string | null
  installed?: number
  pending?: Record<string, unknown> | null
}

export interface RequestCollectionRead {
  id: number
  name: string
  description?: string | null
  item_count: number
  created_at: string
  updated_at?: string | null
}

export interface ResearchModel {
  provider_id?: number | null
  provider_name?: string | null
  model?: string | null
  decided?: boolean
  ready?: boolean
  missing?: string | null
}

export interface ResearchModelIn {
  provider_id?: number | null
  model?: string | null
  confirm_sharing?: boolean
}

export interface ResearchOptions {
  max_requests?: number
  max_minutes?: number
  max_tokens?: number
  unattended?: boolean
  objective?: string | null
}

export interface ResearchSay {
  text: string
}

export interface ResearchStepRead {
  id: number
  hypothesis_id?: number | null
  kind: string
  why: string
  outcome?: string | null
  flow_id?: number | null
  request_method?: string | null
  request_url?: string | null
  request_excerpt?: string | null
  response_status?: number | null
  response_duration_ms?: number | null
  response_excerpt?: string | null
  created_at?: string | null
}

export interface ResolveRequest {
  names?: string[] | null
}

export interface ResolveResult {
  resolved: string[]
  failed: string[]
  records: string[]
  imported?: app__schemas__assets__transfer__ImportResult | null
}

export interface ResultDetail {
  index: number
  payloads: ResultPayload[]
  method: string
  url: string
  status_code?: number | null
  length: number
  duration_ms?: number | null
  matched?: string[]
  error?: string | null
  sent: boolean
  attempts: number
  request_headers?: unknown[][]
  request_body?: MessageBody | null
  request_size?: number
  request_truncated?: boolean
  response_headers?: unknown[][]
  response_body?: MessageBody | null
  response_truncated?: boolean
  mime_type?: string | null
  observed_at?: string | null
}

export interface ResultPage {
  attack_id: number
  items: ResultSummary[]
  original?: ResultSummary | null
  next_cursor?: string | null
}

export interface ResultPayload {
  position: string
  value: string
  captured?: boolean
}

export interface ResultSummary {
  index: number
  payloads: ResultPayload[]
  method: string
  url: string
  status_code?: number | null
  length: number
  duration_ms?: number | null
  matched?: string[]
  error?: string | null
  sent: boolean
  attempts: number
}

export interface RetentionLimits {
  max_flows?: number | null
  max_body_bytes?: number | null
  max_age_days?: number | null
  include_annotated?: boolean
}

export interface RetentionPolicy {
  max_flows?: number | null
  max_body_bytes?: number | null
  max_age_days?: number | null
  include_annotated?: boolean
  enabled?: boolean
  interval_minutes?: number
}

export interface RetentionRun {
  at: string
  deleted: number
  bytes: number
  error?: string | null
}

export interface RetentionSettings {
  policy: RetentionPolicy
  last_run?: RetentionRun | null
}

export interface RetestResult {
  outcome: 'same' | 'changed' | 'unclear' | 'failed'
  message: string
  flow_id: number
  status_code?: number | null
}

export interface RevisionSummary {
  id: number
  note_id: number
  title: string
  size: number
  actor: string
  created_at: string
  updated_at: string
}

export interface RiskAcceptance {
  reason: string
  approved_by: string
  until: string
}

export interface RiskRead {
  open: Record<string, number>
  score: number
  overdue: number
  accepted: number
}

export interface RunOptionsSpec {
  concurrency?: number
  rate?: number
  jitter_ms?: number
  timeout?: number
  retries?: number
  follow_redirects?: boolean
  update_content_length?: boolean
  auth_failures?: number
  session_profile_id?: number | null
  baseline?: boolean
}

export interface RunStart {
  dry_run?: boolean
}

export interface ScanComparison {
  scan_id: number
  other_id?: number | null
  new?: ComparedIssue[]
  persisting?: ComparedIssue[]
  gone?: ComparedIssue[]
  partial?: boolean
}

export interface ScanConfig_Input {
  engines?: string[]
  crawl?: CrawlOptions
  signatures?: SignatureOptions
  http?: HttpOptions
  access?: AccessOptions_Input
  research?: ResearchOptions
}

export interface ScanConfig_Output {
  engines?: string[]
  crawl?: CrawlOptions
  signatures?: SignatureOptions
  http?: HttpOptions
  access?: app__schemas__scan__AccessOptions
  research?: ResearchOptions
}

export interface ScanCreate {
  target_id: number
  url?: string | null
  config?: ScanConfig_Input
  environment_id?: number | null
}

export interface ScanDetail {
  id: number
  target_id: number
  target_identifier?: string | null
  scan_type: ScanType
  status: ScanStatus
  config?: Record<string, unknown>
  result_summary?: Record<string, unknown>
  error_message?: string | null
  findings_count?: number
  environment_id?: number | null
  started_at?: string | null
  completed_at?: string | null
  duration_seconds?: number | null
  created_at?: string | null
  log?: ScanLogLine[]
  progress?: Record<string, unknown>
}

export interface ScanLogLine {
  ts: number
  level: string
  text: string
}

export interface ScanRead {
  id: number
  target_id: number
  target_identifier?: string | null
  scan_type: ScanType
  status: ScanStatus
  config?: Record<string, unknown>
  result_summary?: Record<string, unknown>
  error_message?: string | null
  findings_count?: number
  environment_id?: number | null
  started_at?: string | null
  completed_at?: string | null
  duration_seconds?: number | null
  created_at?: string | null
}

export interface ScanRerun {
  headers?: Record<string, unknown> | null
  menus?: boolean | null
  max_pages?: number | null
}

export interface ScanResearch {
  scan_id: number
  live: boolean
  objective?: string
  requests: number
  max_requests: number
  tokens: number
  max_tokens: number
  hypotheses: HypothesisRead[]
  steps: ResearchStepRead[]
  approvals: ApprovalRead[]
}

export interface ScanRetention {
  days?: number | null
  keep_latest?: number
}

export interface ScanSession {
  headers: Record<string, unknown>
}

export type ScanStatus = 'queued' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'

export interface ScanTrafficRead {
  sent?: number
  requests?: SentRequest[]
  pages?: SitePage[]
}

export type ScanType = 'subdomain_enumeration' | 'javascript_analysis' | 'service_detection' | 'dns_resolution' | 'port_scan' | 'web_crawl' | 'technology_detection' | 'ssl_analysis' | 'vulnerability_scan' | 'custom_signature' | 'full_recon'

export interface ScheduleCreate {
  target_id: number
  name?: string | null
  url?: string | null
  config?: ScanConfig_Input
  every_hours: number
  first_in_minutes?: number | null
}

export interface ScheduleRead {
  id: number
  target_id: number
  name: string
  url?: string | null
  config?: Record<string, unknown>
  every_hours: number
  enabled: boolean
  next_run_at?: string | null
  last_run_at?: string | null
  last_scan_id?: number | null
  last_outcome?: string | null
  last_message?: string | null
  created_at?: string | null
}

export interface ScheduleUpdate {
  name?: string | null
  every_hours?: number | null
  enabled?: boolean | null
}

export interface ScopeCheck {
  enabled: boolean
  in_scope: boolean
  reason?: string | null
}

export interface ScopeEntryInput {
  value: string
  kind?: 'host' | 'wildcard' | 'ip' | 'cidr' | 'url' | 'app' | 'other' | null
  effect?: 'include' | 'exclude'
  eligibility?: 'eligible' | 'ineligible' | 'unknown'
  source?: string
  note?: string | null
  starts_on?: string | null
  ends_on?: string | null
}

export interface ScopeEntryPatch {
  value?: string | null
  kind?: 'host' | 'wildcard' | 'ip' | 'cidr' | 'url' | 'app' | 'other' | null
  effect?: 'include' | 'exclude' | null
  eligibility?: 'eligible' | 'ineligible' | 'unknown' | null
  note?: string | null
  starts_on?: string | null
  ends_on?: string | null
}

export interface ScopeEntryRead {
  id: number
  value: string
  kind: 'host' | 'wildcard' | 'ip' | 'cidr' | 'url' | 'app' | 'other'
  effect: 'include' | 'exclude'
  eligibility: 'eligible' | 'ineligible' | 'unknown'
  source: string
  note?: string | null
  starts_on?: string | null
  ends_on?: string | null
  actor: string
  created_at: string
  in_effect: boolean
}

export interface ScopeRead {
  included: number
  excluded: number
}

export interface ScopeRules {
  in?: string[]
  out?: string[]
}

export interface ScriptAnalysis {
  scripts: number
  endpoints: number
  created: number
}

export interface SecretInput {
  name: string
  value?: string | null
}

export interface SecretRead {
  name: string
  hint?: string
}

export interface SecretSet {
  value: string
}

export interface SectionCreate {
  kind: SectionKind
  title?: string | null
  body?: string
  included?: boolean
  finding_id?: number | null
  note_id?: number | null
  evidence_flow_ids?: number[]
  position?: number | null
}

export type SectionKind = 'summary' | 'scope' | 'methodology' | 'findings' | 'finding' | 'evidence' | 'impact' | 'limitations' | 'remediation' | 'appendix' | 'retest' | 'custom'

export interface SectionOrder {
  section_ids: number[]
}

export interface SectionSpecRead {
  kind: string
  title: string
  required: boolean
  included: boolean
  body: string
  hint: string
}

export interface SectionUpdate {
  title?: string | null
  body?: string | null
  included?: boolean | null
  note_id?: number | null
  evidence_flow_ids?: number[] | null
  base_updated_at?: string | null
  resolve_conflict?: boolean
}

export interface SendPage {
  tab_id: number
  items: SendSummary[]
  next_before_id?: number | null
}

export interface SendRead {
  id: number
  tab_id: number
  flow_id?: number | null
  status: 'completed' | 'failed' | 'cancelled'
  actor: string
  method: string
  url: string
  status_code?: number | null
  response_size?: number | null
  duration_ms: number
  error?: string | null
  note?: string | null
  sent_at: string
  changes?: string[] | null
  raw: string
  scheme: string
  host?: string | null
  port?: number | null
  options: TabSettings
}

export interface SendRequest {
  raw?: string | null
  scheme?: 'http' | 'https' | null
  host?: string | null
  port?: number | null
}

export interface SendResult {
  send: SendRead
  flow?: FlowDetail | null
  tab: TabSummary
}

export interface SendSummary {
  id: number
  tab_id: number
  flow_id?: number | null
  status: 'completed' | 'failed' | 'cancelled'
  actor: string
  method: string
  url: string
  status_code?: number | null
  response_size?: number | null
  duration_ms: number
  error?: string | null
  note?: string | null
  sent_at: string
  changes?: string[] | null
}

export interface SendUpdate {
  note?: string | null
}

export interface SentRequest {
  n: number
  ts: number
  stage: string
  method: string
  url: string
  status?: number | null
  duration_ms?: number
  size?: number
  flow_id?: number | null
}

export interface SequencerRead {
  samples: number
  distinct: number
  duplicates: number
  min_length: number
  max_length: number
  alphabet: number
  estimated_bits: number
  bit_limit: number
  verdict: 'insufficient' | 'weak' | 'reasonable' | 'strong'
  summary: string
  positions: app__schemas__sequencer__PositionRead[]
  fips: FipsRead[]
  fips_note?: string | null
  limitations: string[]
  flows_read?: number | null
}

export interface SequencerRequest {
  samples?: string[] | null
  source?: SequencerSource | null
}

export interface SequencerSource {
  kind: 'cookie' | 'header' | 'body'
  name?: string | null
  pattern?: string | null
  search?: string | null
  flow_ids?: number[]
  limit?: number
}

export interface SessionLabelUpdate {
  label?: string | null
}

export interface SessionProfileCreate {
  name: string
  role?: string | null
  description?: string | null
  headers?: HeaderInput[]
  cookies?: CookieInput[]
  check?: ProfileCheck | null
}

export interface SessionProfileRead {
  id: number
  name: string
  role?: string | null
  description?: string | null
  headers: HeaderRead[]
  cookies: CookieRead[]
  check?: ProfileCheck | null
  health: 'unknown' | 'healthy' | 'expired' | 'failing'
  health_note?: string | null
  health_checked_at?: string | null
  has_login?: boolean
  created_at: string
  updated_at?: string | null
}

export interface SessionProfileUpdate {
  name?: string | null
  role?: string | null
  description?: string | null
  headers?: HeaderInput[] | null
  cookies?: CookieInput[] | null
  check?: ProfileCheck | null
}

export interface SetupRead {
  completed: boolean
}

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export interface SharingPreview {
  provider_id: number
  display_name: string
  destination: string
  mode: string
  model: string | null
  context: Record<string, unknown> | null
  context_shared: boolean
  redacted: boolean
  refs: PreviewRef[]
  sensitive: number
  tools_offered: number
  tools_ask: number
  notice: string
}

export interface SignIn {
  token: string
}

export interface SignatureBulk {
  ids?: number[] | null
  match?: SignatureMatch | null
  action: 'on' | 'off' | 'delete'
}

export interface SignatureBulkResult {
  changed: number
}

export interface SignatureCreate {
  template: string
}

export interface SignatureDetail {
  id: number
  signature_id: string
  name: string
  severity: string
  category?: string | null
  tags?: string[]
  version: string
  author?: string | null
  description?: string | null
  is_active: boolean
  source: SignatureSource
  execution_count?: number
  success_count?: number
  updated_at?: string | null
  template: string
  matchers?: (Record<string, unknown>)[]
  extractors?: (Record<string, unknown>)[]
  references?: string[]
}

export interface SignatureGroup {
  name: string
  total: number
  active: number
  builtin: number
}

export interface SignatureImportResult {
  dry_run: boolean
  files: number
  added: number
  changed: number
  unchanged: number
  quiet: number
  requests: number
  skipped: number
  refused?: RefusedTemplates[]
  templates?: ImportedTemplate[]
}

export interface SignatureMatch {
  search?: string | null
  kind?: 'all' | 'active' | 'custom' | 'imported'
  group?: string | null
}

export interface SignatureOptions {
  ids?: string[]
  tags?: string[]
  severities?: Severity[]
  selection?: 'smart' | 'all'
}

export interface SignaturePage {
  items: SignatureRead[]
  total: number
  groups: SignatureGroup[]
  counts: Record<string, number>
}

export interface SignatureRead {
  id: number
  signature_id: string
  name: string
  severity: string
  category?: string | null
  tags?: string[]
  version: string
  author?: string | null
  description?: string | null
  is_active: boolean
  source: SignatureSource
  execution_count?: number
  success_count?: number
  updated_at?: string | null
}

export interface SignatureRevisionRead {
  id: number
  signature_pk: number
  version?: string | null
  template: string
  checksum: string
  source: string
  actor: string
  created_at?: string | null
}

export type SignatureSource = 'builtin' | 'user'

export interface SignatureUpdate {
  template?: string | null
  is_active?: boolean | null
}

export interface SignatureValidate {
  template: string
}

export interface SinkCommit {
  sinks: SinkSpec[]
  goal?: string | null
  conversation_id?: number | null
  target_id?: number | null
}

export interface SinkSpec {
  title: string
  cwe: string
  file: string
  line: number
  affected_url?: string | null
  affected_parameter?: string | null
  severity?: 'info' | 'low' | 'medium' | 'high' | 'critical'
}

export interface SitePage {
  url: string
  status?: number | null
  mime?: string
  hits?: number
  params?: string[]
  stage?: string
}

export interface SkillChecks {
  ok: boolean
  dependencies?: DependencyCheck[]
  capabilities?: CapabilityCheck[]
  grants?: GrantCheck[]
  missing_grants?: string[]
}

export interface SkillCopy {
  id?: string | null
  scope?: string | null
}

export interface SkillImport {
  markdown?: string | null
  document?: Record<string, unknown> | null
  replace?: boolean
}

export interface SkillPage {
  items: SkillSummary[]
  total: number
}

export interface SkillRead {
  id: string
  scope: string
  name: string
  summary: string
  category: string
  version: string
  number: number
  enabled: boolean
  library_enabled: boolean
  read_only: boolean
  origin: string
  author: string
  license: string
  applies_to: Record<string, unknown>
  requires_grants: string[]
  checklist_count: number
  sections: string[]
  flag_count: number
  shadows?: string[]
  updated_at?: string | null
  requires_context: (Record<string, unknown>)[]
  compatible_with: string[]
  depends_on: (Record<string, unknown>)[]
  config: Record<string, unknown>
  provenance: Record<string, unknown>
  checklist: (Record<string, unknown>)[]
  instructions: string
  section_bodies: app__schemas__skills__read__SectionRead[]
  references: ReferenceRead[]
  flags: FlagRead[]
  checks: SkillChecks
  checksum: string
  version_count: number
  warnings?: app__schemas__skills__checks__IssueRead[]
}

export interface SkillSource {
  markdown?: string | null
  document?: Record<string, unknown> | null
}

export interface SkillSummary {
  id: string
  scope: string
  name: string
  summary: string
  category: string
  version: string
  number: number
  enabled: boolean
  library_enabled: boolean
  read_only: boolean
  origin: string
  author: string
  license: string
  applies_to: Record<string, unknown>
  requires_grants: string[]
  checklist_count: number
  sections: string[]
  flag_count: number
  shadows?: string[]
  updated_at?: string | null
}

export interface SlackConnect {
  bot_token: string
  app_token: string
  provider_id?: number | null
  confirm_sharing?: boolean
}

export interface SnapshotCreate {
  label?: string | null
}

export interface SnapshotSummary {
  id: number
  report_id: number
  number: number
  reason: string
  label?: string | null
  status: ReportStatus
  title: string
  checksum: string
  size: number
  finding_ids?: number[]
  actor: string
  created_at?: string | null
}

export interface SourceSummary {
  count?: number
  confidence?: number
  last_seen?: string | null
}

export interface StandardRead {
  framework: string
  id: string
  title: string
  url: string
}

export interface StaticPreset {
  extensions: string[]
  mime_types: string[]
  mime_prefixes: string[]
}

export type Status = 'pending' | 'blocked' | 'active' | 'completed' | 'cancelled'

export interface StatusChange {
  status: ReportStatus
  force?: boolean
  note?: string | null
}

export interface StatusEventRead {
  id: number
  report_id: number
  from_status: string
  to_status: string
  actor: string
  forced: boolean
  note?: string | null
  created_at?: string | null
}

export interface StatusMatcher {
  kind: 'status'
  id?: string | null
  values: number[]
  negate?: boolean
}

export interface Step {
  id: string
  kind: string
  params?: Record<string, unknown>
  inputs?: Record<string, string>
  retries?: number
  x?: number | null
  y?: number | null
}

export interface StorageLimits {
  max_file_bytes: number
  workspace_quota: number
  revisions_kept: number
  revision_bytes: number
  max_text_bytes: number
  max_note_bytes: number
}

export interface StorageStats {
  files: number
  bytes: number
  archived: number
  archived_bytes: number
  trashed: number
  trashed_bytes: number
  note_backed: number
  quarantined: number
  revisions: number
  revision_bytes: number
  stored_bytes: number
  quota_left: number
  largest: FileBrief[]
  limits: StorageLimits
}

export interface SubdomainRequest {
  domains?: string[] | null
}

export interface SubdomainResult {
  domains: string[]
  tried: number
  found: string[]
  wildcard: string[]
  imported?: app__schemas__assets__transfer__ImportResult | null
}

export interface SuggestRead {
  items: SuggestionRead[]
}

export interface SuggestRequest {
  module?: string | null
  objects?: ContextObject[]
  technologies?: string[]
  topic?: string | null
  limit?: number
}

export interface Suggestion {
  kind: 'path' | 'query' | 'form' | 'json' | 'cookie'
  key: string
  start: number
  end: number
  value: string
}

export interface SuggestionRead {
  id: string
  scope: string
  name: string
  summary: string
  category: string
  version: string
  score: number
  reasons: string[]
  preselect: boolean
  missing_context: string[]
  missing_grants: string[]
}

export interface SyncRunRead {
  id: number
  account_id: number
  kind: 'programs' | 'scope' | 'reports'
  program_id?: number | null
  trigger: string
  outcome: 'ok' | 'partial' | 'failed'
  counts?: Record<string, unknown>
  error_code?: string | null
  error?: string | null
  drift?: string[]
  started_at: string
  finished_at: string
}

export interface TabCreate {
  name?: string | null
  flow_id?: number | null
  raw?: string | null
  scheme?: 'http' | 'https' | null
  host?: string | null
  port?: number | null
  settings?: TabSettings
  note?: string | null
}

export interface TabRead {
  id: number
  name?: string | null
  position: number
  closed_at?: string | null
  source_flow_id?: number | null
  actor: string
  scheme: string
  host?: string | null
  port?: number | null
  request_line: string
  note?: string | null
  session_profile_id?: number | null
  sending?: boolean
  send_count?: number
  last_send?: SendSummary | null
  created_at?: string | null
  updated_at?: string | null
  raw: string
  settings: TabSettings
}

export interface TabReorder {
  ids: number[]
}

export interface TabSettings {
  follow_redirects?: boolean
  timeout?: number
  update_content_length?: boolean
}

export interface TabSettingsUpdate {
  follow_redirects?: boolean | null
  timeout?: number | null
  update_content_length?: boolean | null
}

export interface TabSummary {
  id: number
  name?: string | null
  position: number
  closed_at?: string | null
  source_flow_id?: number | null
  actor: string
  scheme: string
  host?: string | null
  port?: number | null
  request_line: string
  note?: string | null
  session_profile_id?: number | null
  sending?: boolean
  send_count?: number
  last_send?: SendSummary | null
  created_at?: string | null
  updated_at?: string | null
}

export interface TabUpdate {
  name?: string | null
  raw?: string | null
  scheme?: 'http' | 'https' | null
  host?: string | null
  port?: number | null
  settings?: TabSettingsUpdate | null
  note?: string | null
  position?: number | null
  session_profile_id?: number | null
}

export interface TacticCoverageRead {
  tactic: string
  title: string
  status: string
  total?: number
  proven?: number
  attempted?: number
  pending?: number
  objectives?: string[]
}

export type TagColor = 'gray' | 'red' | 'orange' | 'amber' | 'green' | 'teal' | 'blue' | 'violet' | 'pink'

export interface TagCreate {
  name: string
  color?: TagColor
}

export interface TagRead {
  id: number
  name: string
  color: TagColor
  count?: number
  created_at?: string | null
  updated_at?: string | null
}

export interface TagUpdate {
  name?: string | null
  color?: TagColor | null
}

export interface TargetCreate {
  identifier: string
  target_type?: TargetType
  description?: string | null
}

export interface TargetRead {
  id: number
  identifier: string
  target_type: TargetType
  status: TargetStatus
  is_wildcard?: boolean
  ip_address?: string | null
  tech_stack?: string[] | null
  risk_score?: number
  description?: string | null
  last_scanned_at?: string | null
  created_at?: string | null
  findings_count?: number
}

export type TargetStatus = 'active' | 'archived' | 'blacklisted' | 'vulnerable'

export type TargetType = 'web' | 'api' | 'mobile' | 'network' | 'cloud' | 'other'

export interface TargetUpdate {
  target_type?: TargetType | null
  status?: TargetStatus | null
  description?: string | null
  tech_stack?: string[] | null
}

export interface TaskClaim {
  lease_seconds?: number | null
}

export interface TaskClaimed {
  task: TaskRead
  lease_id: string
  lease_expires_at: string | null
}

export interface TaskComplete {
  lease_id: string
  result_text?: string | null
  result_refs?: Ref[]
}

export interface TaskCreate {
  conversation_id?: number | null
  assigned_agent_id?: string | null
  action: string
  instructions?: string
  context_refs?: Ref[]
  max_attempts?: number
  deadline_at?: string | null
  sensitive?: boolean
}

export interface TaskError {
  code: string
  message?: string
}

export interface TaskFail {
  lease_id: string
  error: TaskError
}

export interface TaskProgress {
  lease_id: string
  percent?: number | null
  text?: string | null
  plan?: PlanStep[] | null
}

export interface TaskRead {
  id: number
  conversation_id: number | null
  requested_by: Participant
  assigned_agent_id: string | null
  action: string
  instructions: string
  context_refs: (Record<string, unknown>)[]
  state: string
  state_reason: string | null
  progress: Record<string, unknown> | null
  result_text: string | null
  result_refs: (Record<string, unknown>)[]
  error: Record<string, unknown> | null
  attempts: number
  max_attempts: number
  lease_expires_at: string | null
  deadline_at: string | null
  sensitive: boolean
  created_at: string | null
  updated_at: string | null
  started_at: string | null
  completed_at: string | null
  cancel_requested_at: string | null
}

export type TaskState = 'queued' | 'delivered' | 'running' | 'awaiting_approval' | 'paused' | 'completed' | 'failed' | 'cancelled' | 'expired'

export interface TeamAgentCreate {
  name: string
  duty?: 'researcher' | 'verifier'
  about?: string
  prompt?: string
  icon?: string
  skills?: string[]
  access?: 'read' | 'test'
  provider_id?: number | null
  model?: string | null
  enabled?: boolean
}

export interface TeamAgentRead {
  id: number
  key?: string | null
  name: string
  duty: 'researcher' | 'verifier'
  about: string
  prompt: string
  icon: string
  skills: string[]
  access: 'read' | 'test'
  provider_id?: number | null
  model?: string | null
  enabled: boolean
}

export interface TeamAgentUpdate {
  name?: string | null
  duty?: 'researcher' | 'verifier' | null
  about?: string | null
  prompt?: string | null
  icon?: string | null
  skills?: string[] | null
  access?: 'read' | 'test' | null
  provider_id?: number | null
  model?: string | null
  enabled?: boolean | null
}

export interface TestResult {
  ok: boolean
  code?: string | null
  message?: string | null
  model_count?: number
  latency_ms?: number
  models?: ModelRead[]
}

export interface TextMatcher {
  kind: 'text'
  id?: string | null
  part?: 'headers' | 'body' | 'any'
  mode?: 'literal' | 'regex'
  value: string
  case_sensitive?: boolean
  negate?: boolean
}

export interface TicketDraft {
  tracker_id: number
  title: string
  body: string
  labels?: string[]
}

export interface TicketRead {
  id: number
  finding_id: number
  tracker_id?: number | null
  tracker_kind: 'github' | 'gitlab' | 'jira' | 'linear' | 'defectdojo' | 'plugin'
  key: string
  url: string
  closed: boolean
  synced_at?: string | null
  created_at: string
}

export interface TimeMatcher {
  kind: 'time'
  id?: string | null
  above_ms: number
  negate?: boolean
}

export interface TimelineEntry {
  ts: string
  stage: AutopilotStage
  message: string
}

export interface TokenCheck {
  token?: string | null
  flow_id?: number | null
}

export interface TokenChecks {
  tried: number
  tokens: app__schemas__observation__TokenRead[]
}

export interface TokenCreate {
  name: string
  description?: string | null
  preset?: string | null
  grants?: Record<string, string[]> | null
  expires_at?: string | null
}

export interface TokenIssued {
  token: app__schemas__connections__TokenRead
  plaintext: string
}

export interface TokenUpdate {
  name?: string | null
  description?: string | null
  grants?: Record<string, string[]> | null
  expires_at?: string | null
}

export interface TrackerCreate {
  name: string
  kind: 'github' | 'gitlab' | 'jira' | 'linear' | 'defectdojo' | 'plugin'
  base_url?: string | null
  project: string
  account?: string | null
  issue_type?: string | null
  adapter?: string | null
  labels?: string[]
  token: string
  local_confirmed?: boolean
}

export interface TrackerRead {
  id: number
  name: string
  kind: 'github' | 'gitlab' | 'jira' | 'linear' | 'defectdojo' | 'plugin'
  base_url: string
  project: string
  account?: string | null
  issue_type?: string | null
  adapter?: string | null
  labels: string[]
  token_hint: string
  created_at: string
}

export interface Trigger {
  kind: 'manual' | 'schedule' | 'event'
  every_minutes?: number | null
  event?: string | null
}

export interface UpstreamProxySettings {
  enabled: boolean
  url: string
  username?: string | null
  has_password?: boolean
  bypass: string[]
  socks?: boolean
}

export interface UpstreamProxyTestResult {
  ok: boolean
  message: string
  elapsed_ms: number
}

export interface UpstreamProxyUpdate {
  enabled?: boolean
  url?: string
  username?: string | null
  password?: string | null
  bypass?: string[]
}

export interface UpstreamTLSSettings {
  allow_insecure: boolean
  insecure_hosts: string[]
  ca_bundle?: string | null
  verify_default: boolean
}

export interface UpstreamTLSUpdate {
  allow_insecure?: boolean
  insecure_hosts?: string[]
  ca_bundle?: string | null
}

export interface UrlEncodeStep {
  op: 'url_encode'
  all?: boolean
}

export interface UsageRow {
  calls?: number
  input_tokens?: number
  output_tokens?: number
  estimated_cost?: number | null
  unpriced_calls?: number
  key: string
  label: string
}

export interface UsageSummary {
  days: number
  totals: UsageTotals
  by_provider: UsageRow[]
  by_day: UsageRow[]
  by_conversation: UsageRow[]
}

export interface UsageTotals {
  calls?: number
  input_tokens?: number
  output_tokens?: number
  estimated_cost?: number | null
  unpriced_calls?: number
}

export interface ValidationError {
  loc: (string | number)[]
  msg: string
  type: string
  input?: unknown
  ctx?: Record<string, unknown>
}

export interface ValidationReport {
  valid: boolean
  errors: string[]
  metadata?: Record<string, unknown>
}

export interface VersionRead {
  number: number
  version: string
  name: string
  checksum: string
  author: string
  actor: string
  restored_from?: number | null
  flag_count: number
  current: boolean
  created_at?: string | null
  document: Record<string, unknown>
  markdown: string
}

export interface VersionSummary {
  number: number
  version: string
  name: string
  checksum: string
  author: string
  actor: string
  restored_from?: number | null
  flag_count: number
  current: boolean
  created_at?: string | null
}

export interface ViewCreate {
  module?: ViewModule
  name: string
  query: Record<string, unknown>
  columns?: unknown | null
  pinned?: boolean
}

export type ViewModule = 'history'

export interface ViewRead {
  id: number
  module: ViewModule
  name: string
  query: Record<string, unknown>
  columns?: unknown | null
  pinned: boolean
  created_at?: string | null
  updated_at?: string | null
}

export interface ViewUpdate {
  name?: string | null
  query?: Record<string, unknown> | null
  columns?: unknown | null
  pinned?: boolean | null
}

export interface WebSocketRead {
  host: string
  url: string
  protocol?: string | null
}

export interface WebSocketResult {
  found: WebSocketRead[]
  skipped: PortSkip[]
  tried: number
  created: number
}

export interface WebhookCreate {
  name: string
  url: string
  format?: 'phantom' | 'slack' | 'teams' | 'discord' | 'email' | 'splunk'
  events: string[]
  email_to?: string[] | null
  smtp_username?: string | null
  smtp_password?: string | null
  auth_token?: string | null
  local_confirmed?: boolean
}

export interface WebhookEventRead {
  type: string
  description: string
}

export interface WebhookRead {
  id: number
  name: string
  url: string
  mode: 'remote' | 'local'
  format?: 'phantom' | 'slack' | 'teams' | 'discord' | 'email' | 'splunk'
  email_to?: string[] | null
  events: string[]
  enabled: boolean
  delivered?: number
  failing?: number
  created_at: string
  updated_at: string
}

export interface WebhookSecret {
  webhook: WebhookRead
  secret: string
}

export interface WebhookUpdate {
  name?: string | null
  url?: string | null
  format?: 'phantom' | 'slack' | 'teams' | 'discord' | 'email' | 'splunk' | null
  events?: string[] | null
  enabled?: boolean | null
  local_confirmed?: boolean
}

export interface WeekRead {
  week: string
  opened: number
  resolved: number
}

export interface Window {
  days: ('mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun')[]
  start: string
  end: string
}

export interface WindowInput {
  days: ('mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun')[]
  start: string
  end: string
}

export interface WorkerAck {
  cancelled?: boolean
}

export interface WorkerClaim {
  scan_id: number
  base_url: string
  config: Record<string, unknown>
  scope: Record<string, unknown>
  networks: string[]
  signatures?: (Record<string, unknown>)[]
}

export interface WorkerComplete {
  status: 'completed' | 'failed' | 'cancelled'
  error?: string | null
  summary?: Record<string, unknown>
  unused?: number
}

export interface WorkerFinding {
  title: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
  affected_url?: string | null
  signature_pk?: number | null
  description?: string | null
  remediation?: string | null
  affected_parameter?: string | null
  cwe_id?: string | null
  evidence?: Record<string, unknown> | null
  confidence?: string | null
}

export interface WorkerLease {
  count: number
}

export interface WorkerLeaseRead {
  granted: number
  refused?: string | null
  cancelled?: boolean
}

export interface WorkerLog {
  level?: 'info' | 'warn' | 'error'
  text: string
}

export interface WorkerProgress {
  stage: string
  done: number
  total: number
}

export interface WorkflowPatch {
  name?: string | null
  description?: string | null
  steps?: Step[] | null
  triggers?: Trigger[] | null
  enabled?: boolean | null
}

export interface WorkflowRead {
  id: number
  name: string
  description?: string | null
  enabled: boolean
  version: number
  steps: (Record<string, unknown>)[]
  triggers: (Record<string, unknown>)[]
  template?: string | null
  problems?: (Record<string, unknown>)[]
  created_at: string
  updated_at: string
}

export interface WorkflowRunRead {
  id: number
  workflow_id: number
  version: number
  trigger: string
  dry_run: boolean
  status: string
  state: Record<string, unknown>
  log: (Record<string, unknown>)[]
  error?: string | null
  created_at: string
  started_at?: string | null
  finished_at?: string | null
}

export interface WorkflowVersionRead {
  version: number
  steps: (Record<string, unknown>)[]
  triggers: (Record<string, unknown>)[]
  created_at: string
}

export interface WorkflowWrite {
  name: string
  description?: string | null
  steps: Step[]
  triggers?: Trigger[]
  enabled?: boolean
}

export interface WorkingUpdate {
  left_flow_id?: number | null
  right_flow_id?: number | null
  options?: ComparisonOptions | null
}

export interface WorkspaceRead {
  name: string
  platform: PlatformType
  target_domain: string
  program_url?: string | null
  scope_rules: Record<string, string[]>
  scope_enabled?: boolean
  created_at?: string | null
  updated_at?: string | null
  stats?: WorkspaceStats | null
}

export interface WorkspaceStats {
  targets: number
  findings: number
  by_severity: Record<string, number>
  active_scans: number
  last_activity?: string | null
}

export interface WorkspaceUpdate {
  name?: string | null
  platform?: PlatformType | null
  target_domain?: string | null
  program_url?: string | null
  scope_rules?: ScopeRules | null
  scope_enabled?: boolean | null
}

export interface WsFramePage {
  flow_id: number
  frames: WsFrameRead[]
  next_after_seq?: number | null
}

export interface WsFrameRead {
  seq: number
  direction: 'client' | 'server'
  opcode: string
  size: number
  wire_size: number
  truncated: boolean
  masked: boolean
  compressed: boolean
  inflated: boolean
  fragments: number
  close_code?: number | null
  close_reason?: string | null
  observed_at: string
  payload: WsPayload
}

export interface WsPayload {
  encoding: 'utf-8' | 'base64'
  content: string
  kind: 'text' | 'binary'
  bytes: number
  clipped?: boolean
}

export interface WsSessionSummary {
  client_frames?: number
  server_frames?: number
  client_bytes?: number
  server_bytes?: number
  stored_bytes?: number
  dropped_frames?: number
  extensions?: string | null
  protocol?: string | null
  opened_at?: string | null
  closed_at?: string | null
  close_code?: number | null
  close_reason?: string | null
  closed_by?: 'client' | 'server' | null
  error?: string | null
}

export interface app__schemas__access_checks__AccessOptions {
  unsafe?: boolean
  rate?: number
  owner?: string | null
  trusted?: string[]
}

export interface app__schemas__agent_approval__ApprovalDecision {
  approve: boolean
}

export interface app__schemas__assets__asset__EventRead {
  id: number
  kind: string
  actor: string
  details?: Record<string, unknown>
  created_at?: string | null
}

export interface app__schemas__assets__asset__ObservationRead {
  id: number
  source_kind: string
  source_ref: string
  source_id?: number | null
  observed_at: string
  confidence: number
  details?: Record<string, unknown>
  exists?: boolean | null
}

export interface app__schemas__assets__providers__ProviderRead {
  name: string
  title: string
  needs_key: boolean
  configured: boolean
  used_today: number
  daily_limit: number
}

export interface app__schemas__assets__transfer__GraphEdge {
  id: string
  source: string
  target: string
  relation: string
  origin: string
  sources?: Record<string, number>
  confidence: number
  observation_count: number
  first_seen_at: string
  last_seen_at: string
  details?: Record<string, unknown>
}

export interface app__schemas__assets__transfer__GraphNode {
  id: string
  kind: string
  object_id: number
  label: string
  level: number
  group?: string | null
  type?: string | null
  review?: string | null
  scope?: string | null
  active?: boolean | null
  confidence?: number | null
  finding_count?: number | null
  degree?: number | null
  severity?: string | null
  status?: string | null
  missing?: boolean
}

export interface app__schemas__assets__transfer__ImportResult {
  dry_run: boolean
  format: string
  rows: number
  valid: number
  assets: number
  created?: number
  existing: number
  relations: number
  errors?: (Record<string, unknown>)[]
  error_count?: number
  preview?: ImportPreviewRow[]
  api?: Record<string, unknown> | null
  batch?: string | null
}

export interface app__schemas__assets__transfer__SyncResult {
  rebuild?: boolean
  flows_read?: number
  flow_watermark?: number
  pending_flows?: number
  records_read?: Record<string, number>
  created?: number
  created_by_type?: Record<string, number>
  observed?: number
  relations_created?: number
  removed?: number
  restored?: number
  skipped_limit?: number
  pruned_relations?: number
  rescoped?: number
  duration_ms?: number
  synced_at?: string | null
}

export interface app__schemas__bounty__SnapshotRead {
  id: number
  program_id: number
  items: (Record<string, unknown>)[]
  checksum: string
  diff?: Record<string, unknown> | null
  widened?: boolean
  adopted_at?: string | null
  seen_at?: string | null
  fetched_at?: string | null
}

export interface app__schemas__bounty__SyncResult {
  account: AccountRead
  added: number
  updated: number
  unlisted: number
}

export interface app__schemas__bridge__events__EventRead {
  id: number
  type: string
  conversation_id: number | null
  created_at: string | null
  data: Record<string, unknown>
}

export interface app__schemas__bridge__tasks__ApprovalDecision {
  decision: 'approve' | 'deny'
  always?: boolean
  note?: string | null
}

export interface app__schemas__collections__CollectionCreate {
  name: string
  description?: string | null
}

export interface app__schemas__collections__CollectionUpdate {
  name?: string | null
  description?: string | null
}

export interface app__schemas__collections__ItemUpdate {
  name?: string | null
  raw?: string | null
  scheme?: 'http' | 'https' | null
  host?: string | null
  port?: number | null
  settings?: TabSettings | null
  note?: string | null
  position?: number | null
}

export interface app__schemas__connections__TokenRead {
  id: number
  name: string
  description: string | null
  prefix: string
  status: 'active' | 'expired' | 'revoked'
  grants: Record<string, string[]>
  preset: string | null
  created_at: string | null
  expires_at: string | null
  last_used_at: string | null
  last_used_ip: string | null
  revoked_at: string | null
  revoked_reason: string | null
  rotated_from_id: number | null
  agent_count: number
}

export interface app__schemas__finding_transfer__ImportPreview {
  row: number
  title: string
  severity: string
  target: string
  existing?: boolean
  returned?: boolean
}

export interface app__schemas__intruder__attack__PositionRead {
  name: string
  start: number
  end: number
  char_start: number
  char_end: number
  base: string
}

export interface app__schemas__notes__folder__RevisionRead {
  id: number
  note_id: number
  title: string
  size: number
  actor: string
  created_at: string
  updated_at: string
  body: string
}

export interface app__schemas__notes__note__GraphEdge {
  source: string
  target: string
}

export interface app__schemas__notes__note__GraphNode {
  key: string
  kind: LinkKind
  id: number
  label: string
  exists: boolean
}

export interface app__schemas__notes__note__TemplateRead {
  name: NoteTemplate
  title: string
  description: string
  body: string
}

export interface app__schemas__observation__ObservationRead {
  kind: string
  host: string
  title: string
  severity: Severity
  cwe: string
  text: string
  fix: string
  count: number
  examples: ObservationExample[]
  finding_id?: number | null
}

export interface app__schemas__observation__TokenRead {
  algorithm: string
  claims: string[]
  expires_at?: string | null
  weak_secret?: string | null
  problems: string[]
}

export interface app__schemas__payloads__collection__CollectionCreate {
  name: string
  description?: string | null
  category?: string | null
  tags?: string[]
}

export interface app__schemas__payloads__collection__CollectionUpdate {
  name?: string | null
  description?: string | null
  category?: string | null
  tags?: string[] | null
}

export interface app__schemas__payloads__items__ItemUpdate {
  value: string
}

export interface app__schemas__payloads__transfer__ImportPreview {
  format: 'txt' | 'csv' | 'json'
  encoding: string
  bytes: number
  parsed: number
  count: number
  empties: number
  duplicates: number
  existing_duplicates: number
  trimmed: number
  too_long: number
  first_too_long?: number | null
  items: string[]
  truncated: boolean
  fits: boolean
  item_limit: number
}

export interface app__schemas__payloads__transfer__ImportResult {
  imported: number
  skipped_empty: number
  skipped_duplicates: number
  replaced: number
  encoding: string
  collection: CollectionRead
}

export interface app__schemas__plan__CoverageRead {
  plan_id: number
  tactics?: TacticCoverageRead[]
  untagged: TacticCoverageRead
}

export interface app__schemas__providers__ProviderRead {
  id: number
  agent_id: string | null
  kind: string
  display_name: string
  base_url: string
  mode: string
  local_host: string | null
  local_port: number | null
  model: string | null
  context_limit: number | null
  max_output_tokens: number
  timeout_seconds: number
  price_input_per_mtok: number | null
  price_output_per_mtok: number | null
  budget_conversation_tokens: number | null
  budget_daily_tokens: number | null
  enabled: boolean
  has_secret: boolean
  secret_last4: string | null
  capabilities: Record<string, boolean>
  grants: Record<string, string[]>
  preset: string | null
  auto_approve: string[]
  last_test: LastTest
  created_at: string | null
  updated_at: string | null
}

export interface app__schemas__reports__report__TemplateRead {
  name: ReportTemplate
  title: string
  description: string
  audience: ReportView
  required_meta: string[]
  finding_hint: string
  sections: SectionSpecRead[]
}

export interface app__schemas__reports__review__IssueRead {
  level: string
  code: string
  message: string
  section_id?: number | null
  details?: Record<string, unknown>
}

export interface app__schemas__reports__review__SnapshotRead {
  id: number
  report_id: number
  number: number
  reason: string
  label?: string | null
  status: ReportStatus
  title: string
  checksum: string
  size: number
  finding_ids?: number[]
  actor: string
  created_at?: string | null
  markdown: string
}

export interface app__schemas__reports__review__ValidationRead {
  ok: boolean
  errors: app__schemas__reports__review__IssueRead[]
  warnings: app__schemas__reports__review__IssueRead[]
}

export interface app__schemas__reports__revision__RevisionRead {
  id: number
  report_id: number
  section_id: number
  title: string
  body: string
  actor: string
  written_at?: string | null
  created_at?: string | null
}

export interface app__schemas__reports__section__SectionRead {
  id: number
  report_id: number
  kind: SectionKind
  position: number
  title: string
  body: string
  included: boolean
  hint?: string
  finding_id?: number | null
  note_id?: number | null
  evidence_flow_ids?: number[]
  actor: string
  finding?: FindingLive | null
  links?: NoteLinkRead[]
  open_comments?: number
  created_at?: string | null
  updated_at?: string | null
}

export interface app__schemas__scan__AccessOptions {
  enabled?: boolean
}

export interface app__schemas__sequencer__PositionRead {
  position: number
  distinct: number
  entropy: number
  bits: number
}

export interface app__schemas__skills__checks__IssueRead {
  code: string
  message: string
  field?: string | null
}

export interface app__schemas__skills__checks__ValidationRead {
  valid: boolean
  errors: app__schemas__skills__checks__IssueRead[]
  warnings: app__schemas__skills__checks__IssueRead[]
  flags: FlagRead[]
  checks?: SkillChecks | null
  document?: Record<string, unknown> | null
}

export interface app__schemas__skills__read__SectionRead {
  name: string
  body: string
  tokens: number
}

export interface app__schemas__skills__read__UsageRead {
  conversation_id: number
  id: string
  scope: string
  number: number
  version: string
  part: string
  tokens: number
  actor: string
  created_at?: string | null
}

export interface app__schemas__usage__UsageRead {
  days: number
  flows: number
  traffic_bytes: number
  body_store_bytes: number
  file_bytes: number
  findings: number
  scans: number
  requests_sent: number
  model_tokens: number
  estimated_cost: number
}

export interface app__schemas__workflow__TemplateRead {
  key: string
  name: string
  description: string
  capabilities: string[]
  provenance: string
  requires: string[]
  steps: (Record<string, unknown>)[]
  triggers: (Record<string, unknown>)[]
}

export interface app__services__executive_summary__CoverageRead {
  targets: number
  tested_recent: number
  never_tested: number
  scans_recent: number
  assets: number
}
