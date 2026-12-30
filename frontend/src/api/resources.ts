/**
 * Typed endpoint functions, one group per backend resource.
 */

import type { AccountInput, BountyAccount, BountyProgram, BountyProgramDetail, DirectoryQuery, ProgramPage, ScopeSnapshot, SyncResult } from './bountyTypes'
import type { ApprovalMode, TestingApproval } from './approvalTypes'
import type { Plugin, PluginCatalog, PluginContribution, PluginKind, PluginPermissionId, PluginPolicy, PluginPublisher, PluginRender } from './pluginTypes'
import type { Webhook, WebhookDelivery, WebhookEvent, WebhookInput, WebhookSecret } from './webhookTypes'
import type { ExecutiveSummary } from './executiveTypes'
import type { FindingTicket, TicketDraft, Tracker, TrackerInput } from './trackerTypes'
import type { Integration, IntegrationKind, IntegrationPlace, IntegrationQuestion, IntegrationSetup, IntegrationTest, IntegrationUpdate, LinearConnect, LinearIssueCreate, LinearIssueDraft, SlackConnect } from './integrationTypes'
import type { RecentCves } from './cveTypes'
import type { AttackPaths, Plan, PlanFrontier, PlanProgress } from './planTypes'
import type { NodeSpec, Workflow, WorkflowProblem, WorkflowRun, WorkflowTemplate, WorkflowVersion, WorkflowWrite } from './workflowTypes'

import { API_BASE, fetchBlob, http } from './http'
import type {
  Attack, AttackCreate, AttackEstimate, AttackSummary, AttackResultDetail, AttackUpdate, IntruderSettings,
  PositionsPreview, ResultPage, ResultQuery,
} from './intruderTypes'
import { fileForm, type FindingQuery, type FlowQuery, type PayloadListQuery, type SignatureQuery } from './queries'
import type { HarImportOptions, HarImportResult } from './harTypes'
import type { LoginRead, LoginRunRead, LoginUpdate, SessionProfile, SessionProfileInput } from './sessionProfileTypes'
import type { BrowserCapture, BrowserCaptureRead, BrowserPage, BrowserSession, BrowserStatus } from './browserTypes'
import type { BrowserAction, BrowserDrive, BrowserEvidence, BrowserInputEvent, BrowserProof, BrowserResult, BrowserSeat, BrowserStep } from './driveTypes'
import type { ResearchModel, ResearchModelInput, ScanResearch } from './researchTypes'
import type { ScanTraffic, SentRequest } from './trafficTypes'
import type { TeamAgent, TeamAgentInput } from './teamTypes'
import type { Observations, TokenChecks } from './observationTypes'
import type { AssetCounts, AssetDetail, AssetGraph, AssetGraphQuery, AssetImportInput, AssetImportResult, AssetPage, AssetQuery, AssetReview, GraphView, GraphViewState, AssetProvider, ProviderLookupResult, RecheckPlan, RecheckRead } from './assetTypes'
import type { CollectionDetail, CollectionExport, CollectionItem, CollectionItemInput, GraphQlImportResult, OpenApiImportResult, PostmanImportResult, RequestCollection } from './collectionTypes'
import type { FlowClearResult, FlowDeleteResult, ProxyCaInfo, UpstreamProxyInput, UpstreamProxySettings, UpstreamProxyTest } from './proxyTypes'
import type { ReplaceRule, ReplaceRulesState, ReplaceSample, ReplaceTestResult } from './rewriteTypes'
import type { OobStatus, OobToken, OobTokenDetail } from './oobTypes'
import type { Note, NoteBacklinks, NoteFolder, NoteFolderInput, NoteGraph, NoteInput, NoteLink, NoteListQuery, NotePage, NoteRevision, NoteRevisionSummary, NoteTemplate } from './notesTypes'
import type {
  Report, ReportComment, ReportCreate, ReportRender, ReportSection, ReportSummary, ReportTemplate, ReportUpdate,
  ReportValidation, ReportView, SectionCreate, SectionUpdate, Snapshot, ReportStatusEvent, SectionRevision, SnapshotSummary,
} from './reportTypes'
import type { Comparison, ComparisonCreate, ComparisonUpdate, WorkingUpdate } from './comparerTypes'
import type { AccessCheck, AccessCheckCreate, AccessCheckSummary, AccessCheckUpdate, AccessExpectation, AccessFinding, AccessPreview, AccessRow, AccessSelection } from './accessTypes'
import type { ReconFinding, ReconRun, ReconSummary } from './reconTypes'
import type { AutopilotRun } from './autopilotTypes'
import type {
  AgentRead, AuditPage, AuditQuery, ConnectionsStatus, PermissionModel, TokenCreate, TokenIssued, TokenRead, TokenUpdate, AuditIntegrity,
} from './connectionsTypes'
import type {
  Approval, Conversation, ConversationCreate, ConversationPage, ConversationQuery, ConversationUpdate, Message,
  MessageCreate, MessagePage, Task,
} from './bridgeTypes'
import type {
  DraftDiscover, ModelInfo, PreviewRequest, Provider, ProviderCatalog, ProviderCreate, ProviderGrantsUpdate, ProviderSettings,
  SharingPreview, TestResult, UsageSummary,
} from './providerTypes'
import type { CancelResult, SendPage, SendRead, SendResult, TabCreate, TabRead, TabSummary, TabUpdate } from './repeaterTypes'
import type { WsFrame, WsFramePage, WsFrameQuery } from './websocketTypes'
import type {
  Skill, SkillCategory, SkillDiff, SkillPage, SkillQuery, SkillScope, SkillSuggestContext, SkillSuggestion, SkillUsage, SkillValidation,
  SkillVersion, SkillVersionSummary,
} from './skillTypes'
import type { AttachmentCreate, AttachmentKind, AttachmentUpdate, FileAttachment, FileCreate, FilePage, FilePreview, FileQuery, FileRevision, FileStats, FileText, FileUpdate, FileVerify, ResearchFile } from './fileTypes'
import type { CaptureSettings, CaptureSettingsInput, FlowStats, PruneResult, RetentionLimits, RetentionPolicy, RetentionSettings, BodyStoreStats, BodyStoreVerify } from './captureTypes'
import type {
  Annotation, AnnotationBatchInput, AnnotationBatchResult, AnnotationInput, AnnotationKind, SavedView,
  SavedViewInput, Tag, TagInput,
} from './annotationTypes'
import type {
  PayloadAppendInput, PayloadCategories, PayloadCollection, PayloadCollectionInput,
  PayloadImportPreview, PayloadImportRequest, PayloadImportResult, PayloadItem, PayloadItemChange,
  PayloadItemPage, PayloadNormalizeInput, PayloadSelection,
} from './payloadTypes'
import type {
  EngineInfo, ScanConfig, Finding, FindingInput, DuplicateGroup, ExportReview, FindingChange, FindingRetest, ScanChanges, ScanComparison, ScanSchedule, AppNotification, QuietHours, TemplateRepository, RepositoryPending, CodeSource, CveData, CveEntry, CveLibrary, SignatureRevision, FindingImportInput, FindingImportResult, FindingPatch, FindingRequestItem, FlowDetail, FlowSummary, HostSummary,
  InterceptEdit, InterceptItemDetail, InterceptReleased, InterceptRule, InterceptState, ProxySettings,
  ProxySettingsInput, RedactionSettings, RedactionSettingsInput, UpstreamTls, UpstreamTlsInput, ProxyStatus, McpSwitch,
  ReplayInput, Scan, ScanDetail, ScanInput, Signature, SignatureBulkAction, SignatureMatch, SignaturePage, SignatureTarget,
  SignatureDetail,
  SignatureImportResult,
  AuthorizationDecision, DataPolicy, Diagnostics, SequencerReport, SequencerSource, ScopeCheck, ScopeEntry, ScopeEntryInput, Engagement, EngagementRules, SafetyState, SetupState, SystemInfo, Target, TargetInput, TargetPatch, ValidationReport, Workspace, WorkspaceInput, WorkspaceUsage, ExecutionEnvironment, EnvironmentInput,
} from './types'

export type { FindingQuery, FlowQuery, PayloadListQuery, SignatureQuery } from './queries'

/** Model discovery asks the provider itself, which may take as long as its own 60 s limit. */
const MODEL_DISCOVERY_MS = 90_000

import type { ReportDraft, ReportDraftInput } from './findingTypes'

export const systemApi = {
  info: () => http.get<SystemInfo>('/system/info'),
  setup: (signal?: AbortSignal) => http.get<SetupState>('/system/setup', undefined, signal),
  completeSetup: () => http.post<SetupState>('/system/setup/complete'),
  diagnostics: () => http.get<Diagnostics>('/system/diagnostics'),
  usage: (days: number) => http.get<WorkspaceUsage>('/system/usage', { days }),
  haltState: () => http.get<SafetyState>('/system/halt'),
  halt: (reason?: string) => http.post<SafetyState>('/system/halt', { reason: reason || null }),
  resume: () => http.post<SafetyState>('/system/resume'),
}

export const environmentsApi = {
  list: () => http.get<ExecutionEnvironment[]>('/execution-environments'),
  create: (input: EnvironmentInput) => http.post<{ environment: ExecutionEnvironment; token: string }>('/execution-environments', input),
  update: (id: number, input: EnvironmentInput) => http.patch<ExecutionEnvironment>(`/execution-environments/${id}`, input),
  rotate: (id: number) => http.post<{ environment: ExecutionEnvironment; token: string }>(`/execution-environments/${id}/rotate`, {}),
  remove: (id: number) => http.delete(`/execution-environments/${id}`),
}

export const workspaceApi = {
  get: () => http.get<Workspace>('/workspace'),
  sample: () => http.post<Workspace>('/workspace/sample'),
  update: (input: Partial<WorkspaceInput>) => http.patch<Workspace>('/workspace', input),
  dataPolicy: () => http.get<DataPolicy>('/workspace/data-policy'),
  setDataPolicy: (input: DataPolicy) => http.put<DataPolicy>('/workspace/data-policy', input),
  executiveSummary: () => http.get<ExecutiveSummary>('/workspace/executive-summary'),
}

export const sequencerApi = {
  analyze: (input: { samples: string[] } | { source: SequencerSource }) =>
    http.post<SequencerReport>(`/sequencer/analyze`, input),
}

/**
 * Request collections: named sets of request definitions, opened as
 * Repeater tabs (`docs/guides/collections.md`).
 */
export const collectionsApi = {
  list: () => http.get<RequestCollection[]>(`/collections`),
  create: (input: { name: string; description?: string | null }) => http.post<RequestCollection>(`/collections`, input),
  importOne: (input: CollectionExport) => http.post<RequestCollection>(`/collections/import`, input),
  get: (id: number) => http.get<CollectionDetail>(`/collections/${id}`),
  update: (id: number, input: { name?: string; description?: string | null }) => http.patch<RequestCollection>(`/collections/${id}`, input),
  remove: (id: number) => http.delete(`/collections/${id}`),
  exportOne: (id: number) => http.get<CollectionExport>(`/collections/${id}/export`),
  addItem: (id: number, input: CollectionItemInput) => http.post<CollectionItem>(`/collections/${id}/items`, input),
  updateItem: (id: number, itemId: number, input: Partial<CollectionItemInput> & { position?: number }) =>
    http.patch<CollectionItem>(`/collections/${id}/items/${itemId}`, input),
  removeItem: (id: number, itemId: number) => http.delete(`/collections/${id}/items/${itemId}`),
  importOpenApi: (file: File, name: string, dryRun: boolean, description?: string, baseUrl?: string) =>
    http.post<OpenApiImportResult>(`/collections/import-openapi`, fileForm(file), { name, description, base_url: baseUrl, dry_run: dryRun }),
  importPostman: (file: File, name: string, dryRun: boolean, description?: string) =>
    http.post<PostmanImportResult>(`/collections/import-postman`, fileForm(file), { name, description, dry_run: dryRun }),
  importGraphql: (file: File, name: string, baseUrl: string, dryRun: boolean, description?: string) =>
    http.post<GraphQlImportResult>(`/collections/import-graphql`, fileForm(file), { name, base_url: baseUrl, description, dry_run: dryRun }),
}

/**
 * Session profiles: test identities applied to Repeater sends; values
 * are write-only (`docs/guides/session-profiles.md`).
 */
export const sessionProfilesApi = {
  list: () => http.get<SessionProfile[]>(`/session-profiles`),
  create: (input: SessionProfileInput) => http.post<SessionProfile>(`/session-profiles`, input),
  update: (id: number, input: Partial<SessionProfileInput>) => http.patch<SessionProfile>(`/session-profiles/${id}`, input),
  remove: (id: number) => http.delete(`/session-profiles/${id}`),
  check: (id: number) => http.post<SessionProfile>(`/session-profiles/${id}/check`),
  login: (id: number) => http.get<LoginRead>(`/session-profiles/${id}/login`),
  saveLogin: (id: number, input: LoginUpdate) => http.put<LoginRead>(`/session-profiles/${id}/login`, input),
  draftLogin: (id: number, flowIds: number[]) => http.post<LoginRead>(`/session-profiles/${id}/login/draft`, { flow_ids: flowIds }),
  runLogin: (id: number) => http.post<LoginRunRead>(`/session-profiles/${id}/login/run`),
}

/**
 * The asset inventory: filtered pages, counts, review, sync from
 * recorded research (`docs/guides/assets.md`).
 */
export const assetsApi = {
  list: (query: AssetQuery = {}) => http.get<AssetPage>(`/assets`, { ...query }),
  counts: () => http.get<AssetCounts>(`/assets/counts`),
  get: (id: number) => http.get<AssetDetail>(`/assets/${id}`),
  review: (ids: number[], review: AssetReview) => http.post<{ updated: number; ids: number[] }>(`/assets/review`, { ids, review }),
  update: (id: number, input: { review?: AssetReview; custom_fields?: Record<string, string>; note?: string | null; ownership?: string; ownership_method?: string | null; ownership_note?: string | null }) =>
    http.patch<AssetDetail>(`/assets/${id}`, input),
  remove: (id: number) => http.delete(`/assets/${id}`),
  sync: () => http.post<{ created: number; flows_read: number; pending_flows: number }>(`/assets/sync`),
  graph: (query: AssetGraphQuery = {}) => http.get<AssetGraph>(`/assets/graph`, { ...query }),
  graphViews: () => http.get<GraphView[]>(`/assets/graph/views`),
  saveGraphView: (input: { name: string; state: GraphViewState }) => http.post<GraphView>(`/assets/graph/views`, input),
  updateGraphView: (id: number, input: { name?: string; state?: GraphViewState }) => http.patch<GraphView>(`/assets/graph/views/${id}`, input),
  deleteGraphView: (id: number) => http.delete(`/assets/graph/views/${id}`),
  importInventory: (input: AssetImportInput) => http.post<AssetImportResult>(`/assets/import`, input),
  introspect: (url: string) => http.post<{ flow_id: number; status_code: number | null; imported: AssetImportResult | null; reason: string | null }>(`/assets/graphql-introspection`, { url }),
  subdomains: () => http.post<{ domains: string[]; tried: number; found: string[]; wildcard: string[]; imported: AssetImportResult | null }>(`/assets/subdomains`, {}),
  certificates: () => http.post<{ certificates: { host: string; port: number; subject: string; issuer: string; not_after: string; names: string[] }[]; skipped: { host: string; reason: string }[]; created: number }>(`/assets/certificates`, {}),
  websockets: () => http.post<{ found: { host: string; url: string; protocol?: string | null }[]; skipped: { host: string; reason: string }[]; tried: number; created: number }>(`/assets/websockets`, {}),
  recheck: () => http.get<RecheckRead>(`/assets/recheck`),
  saveRecheck: (plan: RecheckPlan) => http.put<RecheckRead>(`/assets/recheck`, plan),
  runRecheck: () => http.post<RecheckRead>(`/assets/recheck/run`, {}),
  probe: () => http.post<{ answered: { host: string; url: string; status: number }[]; failed: { host: string; reason: string }[]; synced: { created: number } }>(`/assets/probe`, {}),
  ports: () => http.post<{ scanned: string[]; open: number; ports: number; skipped: { host: string; reason: string }[]; imported: AssetImportResult | null }>(`/assets/ports`, {}),
  scripts: () => http.post<{ scripts: number; endpoints: number; created: number }>(`/assets/scripts`),
  resolve: (names?: string[]) => http.post<{ resolved: string[]; failed: string[]; records: string[]; imported: AssetImportResult | null }>(`/assets/resolve`, names ? { names } : {}),
}

/**
 * The research browser of a workspace: a dedicated, proxied browser
 * (`docs/guides/research-browser.md`).
 */
export const browserApi = {
  status: () => http.get<BrowserStatus>('/browser'),
  launch: () => http.post<BrowserSession>(`/browser`),
  stop: () => http.delete(`/browser`),
  deleteProfile: () => http.delete(`/browser/profile`),
  pages: () => http.get<BrowserPage[]>(`/browser/pages`),
  screenshot: (capture: BrowserCapture) => http.post<BrowserCaptureRead>(`/browser/screenshots`, capture),
}

/**
 * Sessions of the research browser: who drives them, the live view, and
 * the steps taken.
 */
export const driveApi = {
  state: () => http.get<BrowserDrive>(`/browser/sessions`),
  openSession: (input: { name?: string; profile_id?: number }) => http.post<BrowserSeat>(`/browser/sessions`, input),
  closeSession: (name: string) => http.delete(`/browser/sessions/${encodeURIComponent(name)}`),
  control: (name: string, holder: 'user' | null) => http.post<BrowserSeat>(`/browser/sessions/${encodeURIComponent(name)}/control`, { holder }),
  open: (name: string, url: string) => http.post<BrowserResult>(`/browser/sessions/${encodeURIComponent(name)}/open`, { url }),
  act: (name: string, action: BrowserAction) => http.post<BrowserResult>(`/browser/sessions/${encodeURIComponent(name)}/act`, { action }),
  screen: async (name: string, view: { width: number; height: number; scale: number }) =>
    (await fetchBlob(`${API_BASE}/browser/sessions/${encodeURIComponent(name)}/screen` + `?width=${view.width}&height=${view.height}&scale=${view.scale}`)).blob,
  input: (name: string, event: BrowserInputEvent) => http.post(`/browser/sessions/${encodeURIComponent(name)}/input`, event),
  saveAccount: (name: string, input: { name?: string; profile_id?: number }) => http.post<SessionProfile>(`/browser/sessions/${encodeURIComponent(name)}/account`, input),
  steps: (limit = 60) => http.get<BrowserStep[]>(`/browser/steps`, { limit }),
  picture: async (stepId: number) => (await fetchBlob(`${API_BASE}/browser/steps/${stepId}/picture`)).blob,
  evidence: (stepId: number, findingId: number) => http.post<BrowserEvidence>(`/browser/steps/${stepId}/evidence`, { finding_id: findingId }),
  prove: (findingId: number) => http.post<BrowserProof>(`/findings/${findingId}/browser-proof`),
}

/**
 * Agents that work together: who they are, and what they work on.
 */
export const bountyApi = {
  accounts: () => http.get<BountyAccount[]>('/bounty/accounts'),
  connect: (input: AccountInput) => http.post<BountyAccount>('/bounty/accounts', input),
  sync: (id: number) => http.post<SyncResult>(`/bounty/accounts/${id}/sync`),
  disconnect: (id: number) => http.delete(`/bounty/accounts/${id}`),
  directory: (query: DirectoryQuery = {}) => http.get<ProgramPage>('/bounty/directory', { ...query }),
  program: (id: number) => http.get<BountyProgramDetail>(`/bounty/programs/${id}`),
  snapshots: (id: number) => http.get<ScopeSnapshot[]>(`/bounty/programs/${id}/snapshots`),
  refresh: (id: number) => http.post<ScopeSnapshot>(`/bounty/programs/${id}/refresh`),
  adopt: (id: number, snapshotId: number) => http.post<ScopeSnapshot>(`/bounty/programs/${id}/snapshots/${snapshotId}/adopt`),
  useProgram: (id: number) => http.put<BountyProgram>(`/bounty/programs/${id}/workspace`, { confirm: true }),
  leaveProgram: (id: number) => http.delete<BountyProgram>(`/bounty/programs/${id}/workspace`),
}

export const teamApi = {
  agents: () => http.get<TeamAgent[]>('/team/agents'),
  addAgent: (input: TeamAgentInput) => http.post<TeamAgent>('/team/agents', input),
  saveAgent: (id: number, input: Partial<TeamAgentInput>) => http.patch<TeamAgent>(`/team/agents/${id}`, input),
  removeAgent: (id: number) => http.delete(`/team/agents/${id}`),
  restore: () => http.post<TeamAgent[]>('/team/agents/restore'),
}

/**
 * What a scan's research thought and did, and the user's say in it.
 */
export const researchApi = {
  model: () => http.get<ResearchModel>('/scan-research-model'),
  setModel: (input: ResearchModelInput) => http.put<ResearchModel>('/scan-research-model', input),
  get: (scanId: number) => http.get<ScanResearch>(`/scans/${scanId}/research`),
  say: (scanId: number, text: string) => http.post<ScanResearch>(`/scans/${scanId}/research/messages`, { text }),
  change: (scanId: number, id: number, action: 'next' | 'drop') => http.patch<ScanResearch>(`/scans/${scanId}/research/hypotheses/${id}`, { action }),
  answer: (scanId: number, id: number, text: string) => http.post<ScanResearch>(`/scans/${scanId}/research/hypotheses/${id}/answer`, { text }),
}

/**
 * What recorded traffic shows; nothing is sent.
 */
export const scopeApi = {
  list: () => http.get<ScopeEntry[]>(`/scope/entries`),
  check: (url: string) => http.get<ScopeCheck>(`/scope/check`, { url }),
  add: (entry: ScopeEntryInput) => http.post<ScopeEntry>(`/scope/entries`, entry),
  update: (entryId: number, changes: Partial<ScopeEntryInput>) => http.patch<ScopeEntry>(`/scope/entries/${entryId}`, changes),
  remove: (entryId: number) => http.delete(`/scope/entries/${entryId}`),
}

export const engagementApi = {
  get: () => http.get<Engagement>(`/engagement`),
  update: (rules: EngagementRules) => http.put<Engagement>(`/engagement`, rules),
  decisions: (outcome?: 'allowed' | 'refused', limit = 20) =>
    http.get<AuthorizationDecision[]>(`/engagement/decisions`, { outcome, limit }),
}

export const targetsApi = {
  list: () => http.get<Target[]>(`/targets`),
  create: (input: TargetInput) => http.post<Target>(`/targets`, input),
  update: (id: number, input: TargetPatch) =>
    http.patch<Target>(`/targets/${id}`, input),
  remove: (id: number) => http.delete(`/targets/${id}`),
}

export const cvesApi = {
  search: (q: string) => http.get<CveEntry[]>('/cves', q ? { q } : {}),
  status: () => http.get<CveLibrary>('/cves/library'),
  update: () => http.post<CveLibrary>('/cves/library'),
  recent: (limit = 20) => http.get<RecentCves>('/cves/recent', { limit }),
}

export const findingsApi = {
  acceptRisk: (id: number, input: { reason: string; approved_by: string; until: string }) =>
    http.post<Finding>(`/findings/${id}/risk-acceptance`, input),
  revokeRisk: (id: number) => http.delete<Finding>(`/findings/${id}/risk-acceptance`),
  reportDraft: (id: number) => http.get<ReportDraft>(`/findings/${id}/report-draft`),
  updateReportDraft: (id: number, input: ReportDraftInput) => http.patch<ReportDraft>(`/findings/${id}/report-draft`, input),
  handOffReportDraft: (id: number) => http.post<ReportDraft>(`/findings/${id}/report-draft/hand-off`, { confirm: true }),
  cve: (id: number, refresh = false) => http.get<CveData>(`/findings/${id}/cve`, refresh ? { refresh: true } : {}),
  list: (query: FindingQuery = {}) =>
    http.get<Finding[]>(`/findings`, { ...query }),
  create: (input: FindingInput) => http.post<Finding>(`/findings`, input),
  update: (id: number, input: FindingPatch) =>
    http.patch<Finding>(`/findings/${id}`, input),
  remove: (id: number) => http.delete(`/findings/${id}`),
  history: (id: number) => http.get<FindingChange[]>(`/findings/${id}/history`),
  requests: (id: number) => http.get<FindingRequestItem[]>(`/findings/${id}/requests`),
  linkRequest: (id: number, flowId: number, note: string | null) =>
    http.post<FindingRequestItem[]>(`/findings/${id}/requests`, { flow_id: flowId, note }),
  unlinkRequest: (id: number, flowId: number) => http.delete<FindingRequestItem[]>(`/findings/${id}/requests/${flowId}`),
  retest: (id: number) => http.post<FindingRetest>(`/findings/${id}/retest`),
  duplicates: () => http.get<DuplicateGroup[]>(`/findings/duplicates`),
  merge: (id: number, intoId: number) => http.post<Finding>(`/findings/${id}/merge`, { into_id: intoId }),
  split: (id: number) => http.post<Finding>(`/findings/${id}/split`),
  checkVersions: (targetId: number) => http.post<FindingImportResult>(`/findings/versions`, {}, { target_id: targetId, dry_run: false }),
  checkSource: (file: File, targetId: number, dryRun: boolean) => http.post<FindingImportResult>(`/findings/source`, fileForm(file), { target_id: targetId, dry_run: dryRun }),
  batch: (input: { ids: number[]; status?: FindingPatch['status']; severity?: FindingPatch['severity']; assignee?: string }) =>
    http.post<{ updated: number }>(`/findings/batch`, input),
}

export const codeSourcesApi = {
  list: () => http.get<CodeSource[]>('/code-sources'),
  add: (input: { name: string; url: string; username?: string; token?: string; private_key?: string }) => http.post<CodeSource>('/code-sources', input),
  check: (id: number, ref: string, targetId: number, dryRun: boolean) =>
    http.post<FindingImportResult>(`/code-sources/${id}/check`, { ref, target_id: targetId, dry_run: dryRun }),
  remove: (id: number) => http.delete(`/code-sources/${id}`),
}

export const scansApi = {
  engines: () => http.get<EngineInfo[]>('/engines'),
  list: () => http.get<Scan[]>(`/scans`),
  get: (id: number) => http.get<ScanDetail>(`/scans/${id}`),
  create: (input: ScanInput) => http.post<Scan>(`/scans`, input),
  pause: (id: number) => http.post<Scan>(`/scans/${id}/pause`),
  resume: (id: number) => http.post<Scan>(`/scans/${id}/resume`),
  setSession: (id: number, headers: Record<string, string>) => http.put<Scan>(`/scans/${id}/session`, { headers }),
  cancel: (id: number) => http.post<Scan>(`/scans/${id}/cancel`),
  remove: (id: number) => http.delete(`/scans/${id}`),
  traffic: (id: number) => http.get<ScanTraffic>(`/scans/${id}/traffic`),
  pageRequests: (id: number, place: string) => http.get<SentRequest[]>(`/scans/${id}/traffic/page`, { place }),
  compare: (id: number, otherId?: number) => http.get<ScanComparison>(`/scans/${id}/compare`, { other_id: otherId }),
  rerun: (id: number, changes?: ScanChanges) => http.post<Scan>(`/scans/${id}/rerun`, changes),
  schedules: () => http.get<ScanSchedule[]>(`/scan-schedules`),
  createSchedule: (input: { target_id: number; url?: string | null; config: unknown; every_hours: number; name?: string }) =>
    http.post<ScanSchedule>(`/scan-schedules`, input),
  updateSchedule: (id: number, input: { enabled?: boolean; every_hours?: number; name?: string }) =>
    http.patch<ScanSchedule>(`/scan-schedules/${id}`, input),
  defaults: () => http.get<ScanConfig>('/scan-defaults'),
  setDefaults: (input: ScanConfig) => http.put<ScanConfig>('/scan-defaults', input),
  retention: () => http.get<{ days: number | null; keep_latest: number }>('/scan-retention'),
  setRetention: (input: { days: number | null; keep_latest: number }) => http.put<{ days: number | null; keep_latest: number }>('/scan-retention', input),
  runSchedule: (id: number) => http.post<ScanSchedule>(`/scan-schedules/${id}/run`),
  deleteSchedule: (id: number) => http.delete(`/scan-schedules/${id}`),
}

export const signaturesApi = {
  list: (query: SignatureQuery = {}) => http.get<Signature[]>('/signatures', { ...query }),
  page: (query: SignatureMatch & { offset?: number; limit?: number }) => http.get<SignaturePage>('/signatures/page', { ...query }),
  get: (id: number) => http.get<SignatureDetail>(`/signatures/${id}`),
  validate: (template: string) => http.post<ValidationReport>('/signatures/validate', { template }),
  create: (template: string) => http.post<SignatureDetail>('/signatures', { template }),
  update: (id: number, input: { template?: string; is_active?: boolean }) =>
    http.patch<SignatureDetail>(`/signatures/${id}`, input),
  remove: (id: number) => http.delete(`/signatures/${id}`),
  importNuclei: (file: File, options: { dry_run?: boolean; active?: boolean }) =>
    http.post<SignatureImportResult>('/signatures/import', fileForm(file), { ...options }),
  bulk: (target: SignatureTarget, action: SignatureBulkAction) => http.post<{ changed: number }>('/signatures/bulk', { ...target, action }),
  revisions: (id: number) => http.get<SignatureRevision[]>(`/signatures/${id}/revisions`),
  restoreRevision: (id: number, revisionId: number) => http.post<SignatureDetail>(`/signatures/${id}/revisions/${revisionId}/restore`),
}

export const settingsApi = {
  redaction: () => http.get<RedactionSettings>('/settings/redaction'),
  saveRedaction: (input: RedactionSettingsInput) => http.put<RedactionSettings>('/settings/redaction', input),
  mcp: () => http.get<McpSwitch>('/settings/mcp'),
  saveMcp: (enabled: boolean) => http.put<McpSwitch>('/settings/mcp', { enabled }),
}

export const proxyApi = {
  status: () => http.get<ProxyStatus>('/proxy/status'),
  start: () => http.post<ProxyStatus>('/proxy/start'),
  stop: () => http.post<ProxyStatus>('/proxy/stop'),
  sessionLabel: (label: string | null) => http.put<ProxyStatus>('/proxy/session-label', { label }),
  settings: () => http.get<ProxySettings>('/proxy/settings'),
  ca: () => http.get<ProxyCaInfo>('/proxy/ca'),
  regenerateCa: () => http.post<ProxyCaInfo>('/proxy/ca/regenerate'),
  upstream: () => http.get<UpstreamProxySettings>('/proxy/upstream'),
  saveUpstream: (input: UpstreamProxyInput) => http.put<UpstreamProxySettings>('/proxy/upstream', input),
  testUpstream: () => http.post<UpstreamProxyTest>('/proxy/upstream/test'),
  saveSettings: (input: ProxySettingsInput) => http.put<ProxySettings>('/proxy/settings', input),
  tls: () => http.get<UpstreamTls>('/proxy/tls'),
  saveTls: (input: UpstreamTlsInput) => http.put<UpstreamTls>('/proxy/tls', input),
  protocols: () => http.get<{ http2: boolean }>('/proxy/protocols'),
  saveProtocols: (input: { http2: boolean }) => http.put<{ http2: boolean }>('/proxy/protocols', input),
  flows: (query: FlowQuery = {}) =>
    http.get<FlowSummary[]>(`/flows`, { ...query }),
  flow: (id: number) => http.get<FlowDetail>(`/flows/${id}`),
  hosts: () => http.get<HostSummary[]>(`/flows/hosts`),
  importHar: (file: File, options: HarImportOptions) =>
    http.post<HarImportResult>(`/flows/import`, fileForm(file), { ...options }),
  clear: () => http.delete<FlowClearResult>(`/flows`),
  deleteFlow: (id: number) => http.delete<FlowDeleteResult>(`/flows/${id}`),
  deleteFlows: (ids: number[]) => http.post<FlowDeleteResult>(`/flows/delete`, { ids }),
  replay: (input: ReplayInput) => http.post<FlowDetail>(`/replay`, input),
}

export const interceptApi = {
  state: () => http.get<InterceptState>('/proxy/intercept'),
  update: (input: Partial<Pick<InterceptState, 'enabled' | 'requests' | 'responses' | 'in_scope_only'>>) =>
    http.put<InterceptState>('/proxy/intercept', input),
  item: (id: number) => http.get<InterceptItemDetail>(`/proxy/intercept/items/${id}`),
  forward: (id: number, edit?: InterceptEdit) => http.post<InterceptReleased>(`/proxy/intercept/items/${id}/forward`, edit ?? {}),
  drop: (id: number) => http.post<InterceptReleased>(`/proxy/intercept/items/${id}/drop`),
  release: () => http.post<{ released: number }>('/proxy/intercept/release'),
  saveRules: (rules: InterceptRule[]) => http.put<InterceptState>('/proxy/intercept/rules', { rules }),
}

/**
 * Out-of-band callback URLs and the requests that reached them.
 */
export const oobApi = {
  status: () => http.get<OobStatus>('/oob-status'),
  setAddress: (url: string | null) => http.put<OobStatus>('/oob-address', { url }),
  mint: (label: string) => http.post<OobToken>('/oob-tokens', { label }),
  list: () => http.get<OobToken[]>('/oob-tokens'),
  get: (token: string) => http.get<OobTokenDetail>(`/oob-tokens/${token}`),
  forget: (token: string) => http.delete<void>(`/oob-tokens/${token}`),
}

/**
 * Match and replace rules: read by anyone who uses the proxy, saved by
 * the user only.
 */
export const matchReplaceApi = {
  rules: () => http.get<ReplaceRulesState>('/proxy/match-replace'),
  save: (rules: ReplaceRule[]) => http.put<ReplaceRulesState>('/proxy/match-replace', { rules }),
  test: (rules: ReplaceRule[], sample: ReplaceSample) => http.post<ReplaceTestResult>('/proxy/match-replace/test', { rules, sample }),
}

/**
 * Payload library through a workspace's tree, which reaches the workspace's own
 * collections and the global ones. The global tree is used to create a
 * global collection.
 */
export const payloadsApi = {
  collections: (query: PayloadListQuery = {}) =>
    http.get<PayloadCollection[]>(`/payloads/collections`, { ...query }),
  create: (input: PayloadCollectionInput) =>
    http.post<PayloadCollection>(`/payloads/collections`, input),
  createGlobal: (input: PayloadCollectionInput) => http.post<PayloadCollection>('/payloads/collections', input),
  categories: () => http.get<PayloadCategories>(`/payloads/categories`),
  update: (id: number, input: PayloadCollectionInput) =>
    http.patch<PayloadCollection>(`/payloads/collections/${id}`, input),
  duplicate: (id: number, name?: string) => http.post<PayloadCollection>(`/payloads/collections/${id}/duplicate`, { name }),
  archive: (id: number) => http.post<PayloadCollection>(`/payloads/collections/${id}/archive`),
  restore: (id: number) => http.post<PayloadCollection>(`/payloads/collections/${id}/restore`),
  remove: (id: number) => http.delete(`/payloads/collections/${id}`),
  items: (id: number, cursor: string | null = null, limit = 500, search: string | null = null) =>
    http.get<PayloadItemPage>(`/payloads/collections/${id}/items`, { cursor, limit, search }),
  append: (id: number, input: PayloadAppendInput) =>
    http.post<PayloadItemChange>(`/payloads/collections/${id}/items`, input),
  editItem: (id: number, itemId: number, value: string) =>
    http.patch<PayloadItem>(`/payloads/collections/${id}/items/${itemId}`, { value }),
  removeItems: (id: number, selection: PayloadSelection) =>
    http.post<PayloadItemChange>(`/payloads/collections/${id}/items/delete`, selection),
  normalize: (id: number, input: PayloadNormalizeInput) =>
    http.post<PayloadItemChange>(`/payloads/collections/${id}/items/normalize`, input),
  preview: (input: PayloadImportRequest & { collection_id?: number; preview_items?: number }) =>
    http.post<PayloadImportPreview>(`/payloads/import/preview`, input),
  importItems: (id: number, input: PayloadImportRequest & { mode: 'append' | 'replace' }) =>
    http.post<PayloadImportResult>(`/payloads/collections/${id}/import`, input),
}

export const captureApi = {
  settings: () => http.get<CaptureSettings>('/proxy/capture'),
  save: (input: CaptureSettingsInput) => http.put<CaptureSettings>('/proxy/capture', input),
  retention: () => http.get<RetentionSettings>('/proxy/retention'),
  saveRetention: (policy: RetentionPolicy) => http.put<RetentionSettings>('/proxy/retention', policy),
  stats: () => http.get<FlowStats>(`/flows/stats`),
  prune: (dryRun: boolean, limits?: RetentionLimits) =>
    http.post<PruneResult>(`/flows/prune`, { dry_run: dryRun, limits }),
  bodies: () => http.get<BodyStoreStats>('/proxy/bodies'),
  verifyBodies: () => http.post<BodyStoreVerify>('/proxy/bodies/verify'),
}

export const wsApi = {
  frames: (flowId: number, query: WsFrameQuery = {}) =>
    http.get<WsFramePage>(`/flows/${flowId}/frames`, { ...query }),
  frame: (flowId: number, seq: number) =>
    http.get<WsFrame>(`/flows/${flowId}/frames/${seq}`),
}

export const annotationsApi = {
  tags: () => http.get<Tag[]>(`/tags`),
  createTag: (input: TagInput) => http.post<Tag>(`/tags`, input),
  updateTag: (id: number, input: TagInput) => http.patch<Tag>(`/tags/${id}`, input),
  deleteTag: (id: number) => http.delete(`/tags/${id}`),
  list: (kind: AnnotationKind, ids: number[]) =>
    http.get<Annotation[]>(`/annotations`, { kind, ids }),
  byTag: (tagId: number, beforeId?: number) =>
    http.get<Annotation[]>(`/annotations`, { tag: [tagId], before_id: beforeId, limit: 1000 }),
  set: (kind: AnnotationKind, id: number, input: AnnotationInput) =>
    http.put<Annotation>(`/annotations/${kind}/${id}`, input),
  batch: (input: AnnotationBatchInput) => http.post<AnnotationBatchResult>(`/annotations/batch`, input),
  views: () => http.get<SavedView[]>(`/views`, { module: 'history' }),
  createView: (input: SavedViewInput) => http.post<SavedView>(`/views`, { module: 'history', ...input }),
  updateView: (id: number, input: SavedViewInput) => http.patch<SavedView>(`/views/${id}`, input),
  deleteView: (id: number) => http.delete(`/views/${id}`),
}

export const intruderApi = {
  list: () => http.get<AttackSummary[]>(`/attacks`),
  create: (input: AttackCreate) => http.post<Attack>(`/attacks`, input),
  positions: (template: string) => http.post<PositionsPreview>(`/attacks/positions`, { template }),
  get: (id: number) => http.get<Attack>(`/attacks/${id}`),
  update: (id: number, input: AttackUpdate) => http.patch<Attack>(`/attacks/${id}`, input),
  remove: (id: number) => http.delete(`/attacks/${id}`),
  estimate: (id: number) => http.post<AttackEstimate>(`/attacks/${id}/estimate`),
  start: (id: number) => http.post<Attack>(`/attacks/${id}/start`),
  pause: (id: number) => http.post<Attack>(`/attacks/${id}/pause`),
  resume: (id: number) => http.post<Attack>(`/attacks/${id}/resume`),
  cancel: (id: number) => http.post<Attack>(`/attacks/${id}/cancel`),
  results: (id: number, query: ResultQuery = {}) =>
    http.get<ResultPage>(`/attacks/${id}/results`, { ...query }),
  result: (id: number, index: number) =>
    http.get<AttackResultDetail>(`/attacks/${id}/results/${index}`),
  original: (id: number) =>
    http.get<AttackResultDetail>(`/attacks/${id}/results/original`),
  saveResult: (id: number, index: number) =>
    http.post<FlowDetail>(`/attacks/${id}/results/${index}/save`),
  settings: () => http.get<IntruderSettings>('/settings/intruder'),
  saveSettings: (input: IntruderSettings) => http.put<IntruderSettings>('/settings/intruder', input),
}

export const repeaterApi = {
  tabs: (closed = false) =>
    http.get<TabSummary[]>(`/repeater/tabs`, { closed, limit: closed ? 20 : undefined }),
  create: (input: TabCreate) => http.post<TabRead>(`/repeater/tabs`, input),
  reorder: (ids: number[]) => http.post<TabSummary[]>(`/repeater/tabs/reorder`, { ids }),
  tab: (id: number) => http.get<TabRead>(`/repeater/tabs/${id}`),
  update: (id: number, input: TabUpdate) => http.patch<TabRead>(`/repeater/tabs/${id}`, input),
  duplicate: (id: number) => http.post<TabRead>(`/repeater/tabs/${id}/duplicate`),
  close: (id: number) => http.post<TabRead>(`/repeater/tabs/${id}/close`),
  reopen: (id: number) => http.post<TabRead>(`/repeater/tabs/${id}/reopen`),
  send: (id: number, raw: string) => http.post<SendResult>(`/repeater/tabs/${id}/send`, { raw }),
  cancel: (id: number) => http.post<CancelResult>(`/repeater/tabs/${id}/cancel`),
  sends: (id: number, beforeId?: number) =>
    http.get<SendPage>(`/repeater/tabs/${id}/sends`, { before_id: beforeId, limit: 50 }),
  sendDetail: (id: number, sendId: number) => http.get<SendRead>(`/repeater/tabs/${id}/sends/${sendId}`),
  noteSend: (id: number, sendId: number, note: string | null) =>
    http.patch<SendRead>(`/repeater/tabs/${id}/sends/${sendId}`, { note }),
  restore: (id: number, sendId: number) => http.post<TabRead>(`/repeater/tabs/${id}/sends/${sendId}/restore`),
}

/**
 * Comparer: the working comparison the interface fills and saved
 * comparisons. Diffs are computed in the interface from the two flows.
 */
export const comparerApi = {
  list: () => http.get<Comparison[]>(`/comparisons`),
  create: (input: ComparisonCreate) => http.post<Comparison>(`/comparisons`, input),
  working: () => http.get<Comparison | null>(`/comparisons/working`),
  saveWorking: (input: WorkingUpdate) => http.put<Comparison>(`/comparisons/working`, input),
  get: (id: number) => http.get<Comparison>(`/comparisons/${id}`),
  update: (id: number, input: ComparisonUpdate) => http.patch<Comparison>(`/comparisons/${id}`, input),
  remove: (id: number) => http.delete(`/comparisons/${id}`),
}

export const reconApi = {
  list: () => http.get<ReconSummary[]>(`/recon`),
  start: (input: { host: string; active: boolean }) => http.post<ReconRun>(`/recon`, input),
  get: (id: number) => http.get<ReconRun>(`/recon/${id}`),
  cancel: (id: number) => http.post<ReconRun>(`/recon/${id}/cancel`),
  remove: (id: number) => http.delete(`/recon/${id}`),
  recordFinding: (id: number, check: string) => http.post<ReconFinding>(`/recon/${id}/findings`, { check }),
}

export const autopilotApi = {
  list:   (targetId?: number) => http.get<AutopilotRun[]>(`/autopilot-runs`, targetId ? { target_id: targetId } : undefined),
  start:  (input: { target_id: number; url?: string; goal?: string; unattended?: boolean }) => http.post<AutopilotRun>(`/autopilot-runs`, input),
  get:    (id: number) => http.get<AutopilotRun>(`/autopilot-runs/${id}`),
  redirect: (id: number, goal: string | null) => http.post<AutopilotRun>(`/autopilot-runs/${id}/goal`, { goal }),
  pause:  (id: number) => http.post<AutopilotRun>(`/autopilot-runs/${id}/pause`),
  resume: (id: number) => http.post<AutopilotRun>(`/autopilot-runs/${id}/resume`),
  stop:   (id: number) => http.post<AutopilotRun>(`/autopilot-runs/${id}/stop`),
  remove: (id: number) => http.delete(`/autopilot-runs/${id}`),
}

export const accessApi = {
  preview: (input: AccessSelection) => http.post<AccessPreview>(`/access-checks/preview`, input),
  list: () => http.get<AccessCheckSummary[]>(`/access-checks`),
  create: (input: AccessCheckCreate) => http.post<AccessCheck>(`/access-checks`, input),
  get: (id: number) => http.get<AccessCheck>(`/access-checks/${id}`),
  update: (id: number, input: AccessCheckUpdate) => http.patch<AccessCheck>(`/access-checks/${id}`, input),
  cancel: (id: number) => http.post<AccessCheckSummary>(`/access-checks/${id}/cancel`),
  rerun: (id: number) => http.post<AccessCheck>(`/access-checks/${id}/rerun`),
  remove: (id: number) => http.delete(`/access-checks/${id}`),
  recordFinding: (id: number, rowId: number, account: string | null) =>
    http.post<AccessFinding>(`/access-checks/${id}/rows/${rowId}/finding`, { account }),
  markExpected: (id: number, rowId: number) =>
    http.post<AccessRow>(`/access-checks/${id}/rows/${rowId}/expected`),
  clearExpected: (id: number, rowId: number) =>
    http.delete<AccessRow>(`/access-checks/${id}/rows/${rowId}/expected`),
  expectations: () => http.get<AccessExpectation[]>(`/access-expectations`),
  forgetExpectation: (expectationId: number) => http.delete(`/access-expectations/${expectationId}`),
}

export const notesApi = {
  list: (query: NoteListQuery = {}) => http.get<NotePage>(`/notes`, { ...query }),
  create: (input: NoteInput) => http.post<Note>(`/notes`, input),
  templates: () => http.get<NoteTemplate[]>(`/notes/templates`),
  get: (id: number) => http.get<Note>(`/notes/${id}`),
  update: (id: number, input: NoteInput) => http.patch<Note>(`/notes/${id}`, input),
  archive: (id: number) => http.post<Note>(`/notes/${id}/archive`),
  restore: (id: number) => http.post<Note>(`/notes/${id}/restore`),
  remove: (id: number) => http.delete(`/notes/${id}`),
  revisions: (id: number) => http.get<NoteRevisionSummary[]>(`/notes/${id}/revisions`),
  revision: (id: number, revisionId: number) => http.get<NoteRevision>(`/notes/${id}/revisions/${revisionId}`),
  restoreRevision: (id: number, revisionId: number) => http.post<Note>(`/notes/${id}/revisions/${revisionId}/restore`),
  graph: (archived = false) => http.get<NoteGraph>(`/notes/graph`, { archived }),
  backlinks: (kind: string, id: number) => http.get<NoteBacklinks>(`/notes/backlinks`, { kind, id }),
  folders: () => http.get<NoteFolder[]>(`/notes/folders`),
  createFolder: (input: NoteFolderInput) => http.post<NoteFolder>(`/notes/folders`, input),
  updateFolder: (id: number, input: NoteFolderInput) => http.patch<NoteFolder>(`/notes/folders/${id}`, input),
  removeFolder: (id: number) => http.delete(`/notes/folders/${id}`),
}

/**
 * Report Studio. Exports are downloads built from `API_BASE` where they
 * are made (`utils/reports/exportUrl.ts`).
 */
export const reportsApi = {
  list: () => http.get<ReportSummary[]>(`/reports`),
  create: (input: ReportCreate) => http.post<Report>(`/reports`, input),
  templates: () => http.get<ReportTemplate[]>(`/reports/templates`),
  get: (id: number) => http.get<Report>(`/reports/${id}`),
  update: (id: number, input: ReportUpdate) => http.patch<Report>(`/reports/${id}`, input),
  remove: (id: number) => http.delete(`/reports/${id}`),
  status: (id: number, status: string, force = false) => http.post<Report>(`/reports/${id}/status`, { status, force }),
  addSection: (id: number, input: SectionCreate) => http.post<ReportSection>(`/reports/${id}/sections`, input),
  reorder: (id: number, sectionIds: number[]) => http.put<Report>(`/reports/${id}/sections/order`, { section_ids: sectionIds }),
  updateSection: (id: number, sectionId: number, input: SectionUpdate) =>
    http.patch<ReportSection>(`/reports/${id}/sections/${sectionId}`, input),
  refreshSection: (id: number, sectionId: number) => http.post<ReportSection>(`/reports/${id}/sections/${sectionId}/refresh`),
  removeSection: (id: number, sectionId: number) => http.delete(`/reports/${id}/sections/${sectionId}`),
  comments: (id: number) => http.get<ReportComment[]>(`/reports/${id}/comments`),
  addComment: (id: number, body: string, sectionId: number | null) =>
    http.post<ReportComment>(`/reports/${id}/comments`, { body, section_id: sectionId }),
  updateComment: (id: number, commentId: number, input: { body?: string; resolved?: boolean }) =>
    http.patch<ReportComment>(`/reports/${id}/comments/${commentId}`, input),
  removeComment: (id: number, commentId: number) => http.delete(`/reports/${id}/comments/${commentId}`),
  validate: (id: number) => http.get<ReportValidation>(`/reports/${id}/validate`),
  render: (id: number, format: 'markdown' | 'html', view: ReportView) =>
    http.get<ReportRender>(`/reports/${id}/render`, { format, view }),
  snapshots: (id: number) => http.get<SnapshotSummary[]>(`/reports/${id}/snapshots`),
  history: (id: number) => http.get<ReportStatusEvent[]>(`/reports/${id}/history`),
  revisions: (id: number, sectionId: number) => http.get<SectionRevision[]>(`/reports/${id}/sections/${sectionId}/revisions`),
  restoreRevision: (id: number, sectionId: number, revisionId: number) =>
    http.post<ReportSection>(`/reports/${id}/sections/${sectionId}/revisions/${revisionId}/restore`),
  createSnapshot: (id: number, label: string | null) =>
    http.post<Snapshot>(`/reports/${id}/snapshots`, label ? { label } : {}),
}

export const connectionsApi = {
  status: () => http.get<ConnectionsStatus>('/connections/status'),
  permissions: () => http.get<PermissionModel>('/connections/permissions'),
  tokens: () => http.get<TokenRead[]>('/connections/tokens'),
  createToken: (input: TokenCreate) => http.post<TokenIssued>('/connections/tokens', input),
  token: (id: number) => http.get<TokenRead>(`/connections/tokens/${id}`),
  updateToken: (id: number, input: TokenUpdate) => http.patch<TokenRead>(`/connections/tokens/${id}`, input),
  rotateToken: (id: number) => http.post<TokenIssued>(`/connections/tokens/${id}/rotate`),
  revokeToken: (id: number) => http.post<TokenRead>(`/connections/tokens/${id}/revoke`),
  agents: () => http.get<AgentRead[]>('/connections/agents'),
  agent: (id: string) => http.get<AgentRead>(`/connections/agents/${id}`),
  renameAgent: (id: string, displayName: string) => http.patch<AgentRead>(`/connections/agents/${id}`, { display_name: displayName }),
  disconnectAgent: (id: string) => http.post<AgentRead>(`/connections/agents/${id}/disconnect`),
  activity: (query: AuditQuery = {}) => http.get<AuditPage>('/connections/activity', { ...query }),
  auditIntegrity: () => http.get<AuditIntegrity>('/connections/activity/integrity'),
  sealAudit: () => http.post<AuditIntegrity>('/connections/activity/seal'),
}

export const providersApi = {
  list: () => http.get<Provider[]>('/connections/providers'),
  catalog: () => http.get<ProviderCatalog>('/connections/providers/catalog'),
  get: (id: number) => http.get<Provider>(`/connections/providers/${id}`),
  create: (input: ProviderCreate) => http.post<Provider>('/connections/providers', input),
  update: (id: number, input: ProviderSettings) => http.patch<Provider>(`/connections/providers/${id}`, input),
  remove: (id: number) => http.delete(`/connections/providers/${id}`),
  setSecret: (id: number, value: string) => http.put<Provider>(`/connections/providers/${id}/secret`, { value }),
  clearSecret: (id: number) => http.delete<Provider>(`/connections/providers/${id}/secret`),
  grants: (id: number, input: ProviderGrantsUpdate) => http.put<Provider>(`/connections/providers/${id}/grants`, input),
  test: (id: number) => http.post<TestResult>(`/connections/providers/${id}/test`),
  models: (id: number) => http.get<ModelInfo[]>(`/connections/providers/${id}/models`, undefined, undefined, MODEL_DISCOVERY_MS),
  discover: (input: DraftDiscover) => http.post<TestResult>('/connections/providers/discover', input),
  preview: (id: number, input: PreviewRequest) => http.post<SharingPreview>(`/connections/providers/${id}/preview`, input),
  usage: (days = 30, providerId?: number) => http.get<UsageSummary>('/connections/providers/usage', { days, provider_id: providerId }),
}

export const bridgeApi = {
  conversations: (query: ConversationQuery) => http.get<ConversationPage>('/bridge/conversations', { ...query }),
  createConversation: (input: ConversationCreate) => http.post<Conversation>('/bridge/conversations', input),
  conversation: (id: number) => http.get<Conversation>(`/bridge/conversations/${id}`),
  updateConversation: (id: number, input: ConversationUpdate) => http.patch<Conversation>(`/bridge/conversations/${id}`, input),
  messages: (id: number, afterSeq: number, limit: number) =>
    http.get<MessagePage>(`/bridge/conversations/${id}/messages`, { after_seq: afterSeq, limit }),
  send: (id: number, input: MessageCreate, key: string) =>
    http.post<Message>(`/bridge/conversations/${id}/messages`, input, undefined, { 'Idempotency-Key': key }),
  retry: (id: number) => http.post<Message>(`/bridge/messages/${id}/retry`),
  edit: (id: number, content: string) => http.put<Message>(`/bridge/messages/${id}`, { content }),
  tasks: (conversationId?: number) => http.get<Task[]>('/bridge/tasks', { conversation_id: conversationId, limit: 200 }),
  cancelTask: (id: number) => http.post<Task>(`/bridge/tasks/${id}/cancel`),
  pauseTask: (id: number) => http.post<Task>(`/bridge/tasks/${id}/pause`),
  resumeTask: (id: number) => http.post<Task>(`/bridge/tasks/${id}/resume`),
  approvals: () => http.get<Approval[]>('/bridge/approvals', { limit: 200 }),
  standing: (conversationId: number) => http.get<Approval[]>('/bridge/approvals', { standing: conversationId }),
  decide: (id: number, decision: 'approve' | 'deny', always = false) => http.post<Approval>(`/bridge/approvals/${id}`, { decision, always }),
}

/**
 * The global skill library (built-in and the user's own skills). Content
 * travels as `SKILL.md` text; `scope` reads one layer instead of the
 * visible skill.
 */
export const skillsApi = {
  list: (query: SkillQuery = {}) => http.get<SkillPage>('/skills', { ...query }),
  categories: () => http.get<SkillCategory[]>('/skills/categories'),
  get: (id: string, scope?: SkillScope) => http.get<Skill>(`/skills/${id}`, { scope }),
  create: (markdown: string) => http.post<Skill>('/skills', { markdown }),
  save: (id: string, markdown: string) => http.put<Skill>(`/skills/${id}`, { markdown }),
  remove: (id: string) => http.delete(`/skills/${id}`),
  enable: (id: string, scope?: SkillScope) => http.post<Skill>(`/skills/${id}/enable`, {}, { scope }),
  disable: (id: string, scope?: SkillScope) => http.post<Skill>(`/skills/${id}/disable`, {}, { scope }),
  copy: (id: string, scope?: SkillScope) => http.post<Skill>(`/skills/${id}/copy`, { scope }),
  validate: (markdown: string) => http.post<SkillValidation>('/skills/validate', { markdown }),
  import: (markdown: string, replace = false) => http.post<Skill>('/skills/import', { markdown, replace }),
  versions: (id: string, scope?: SkillScope) => http.get<SkillVersionSummary[]>(`/skills/${id}/versions`, { scope }),
  version: (id: string, number: number, scope?: SkillScope) => http.get<SkillVersion>(`/skills/${id}/versions/${number}`, { scope }),
  diff: (id: string, from: number, to?: number, scope?: SkillScope) => http.get<SkillDiff>(`/skills/${id}/diff`, { from, to, scope }),
  restore: (id: string, number: number) => http.post<Skill>(`/skills/${id}/versions/${number}/restore`),
  suggest: (context: SkillSuggestContext) => http.post<{ items: SkillSuggestion[] }>('/skills/suggest', context),
  usage: (conversationId: number) => http.get<SkillUsage[]>('/skills/usage', { conversation_id: conversationId }),
}

/**
 * A workspace's files: listing and search, create and upload, rename, move,
 * bookmark and tags, text and previews, revisions, archive, trash and
 * storage statistics. Folders are the note folders (`notesApi`).
 */
export const filesApi = {
  list: (query: FileQuery = {}) => http.get<FilePage>(`/files`, { ...query }),
  get: (id: number) => http.get<ResearchFile>(`/files/${id}`),
  create: (input: FileCreate) => http.post<ResearchFile>(`/files`, input),
  upload: (file: Blob, name: string, folderId: number | null) =>
    http.upload<ResearchFile>(`/files/upload`, file, { name, folder_id: folderId }),
  update: (id: number, input: FileUpdate) => http.patch<ResearchFile>(`/files/${id}`, input),
  duplicate: (id: number) => http.post<ResearchFile>(`/files/${id}/duplicate`, {}),
  redactedCopy: (id: number) =>
    http.post<{ file: ResearchFile; original_id: number; original_sha256: string; changed: boolean }>(`/files/${id}/redacted-copy`),
  archive: (id: number) => http.post<ResearchFile>(`/files/${id}/archive`),
  unarchive: (id: number) => http.post<ResearchFile>(`/files/${id}/unarchive`),
  text: (id: number) => http.get<FileText>(`/files/${id}/text`),
  saveText: (id: number, text: string, expectedVersion: number) =>
    http.put<ResearchFile>(`/files/${id}/text`, { text, expected_version: expectedVersion }),
  preview: (id: number) => http.get<FilePreview>(`/files/${id}/preview`),
  verify: (id: number) => http.get<FileVerify>(`/files/${id}/verify`),
  revisions: (id: number) => http.get<FileRevision[]>(`/files/${id}/revisions`),
  restoreRevision: (id: number, number: number) =>
    http.post<ResearchFile>(`/files/${id}/revisions/${number}/restore`),
  trash: (id: number) => http.delete<ResearchFile>(`/files/${id}`),
  restore: (id: number) => http.post<ResearchFile>(`/files/${id}/restore`),
  purge: (id: number) => http.post<void>(`/files/${id}/purge`),
  emptyTrash: () => http.delete(`/files/trash`),
  stats: () => http.get<FileStats>(`/files/stats`),
  starterFolders: () => http.post(`/files/starter-folders`),
}

/**
 * Files attached to findings and reports as evidence: each pins the
 * revision that was evidence and copies nothing.
 */
export const attachmentsApi = {
  list: (kind: AttachmentKind, objectId: number) =>
    http.get<FileAttachment[]>(`/attachments`, { kind, object_id: objectId }),
  create: (input: AttachmentCreate) => http.post<FileAttachment>(`/attachments`, input),
  update: (id: number, input: AttachmentUpdate) => http.patch<FileAttachment>(`/attachments/${id}`, input),
  remove: (id: number) => http.delete(`/attachments/${id}`),
  ofFile: (fileId: number) => http.get<FileAttachment[]>(`/files/${fileId}/attachments`),
}

export const notificationsApi = {
  list: () => http.get<AppNotification[]>('/notifications'),
  unreadCount: () => http.get<{ unread: number }>('/notifications/unread-count'),
  markRead: (ids?: number[]) => http.post<{ marked: number }>('/notifications/read', ids ? { ids } : {}),
  quiet: () => http.get<QuietHours>('/notifications/quiet'),
  setQuiet: (input: QuietHours) => http.put<QuietHours>('/notifications/quiet', input),
}

export const repositoriesApi = {
  list: () => http.get<TemplateRepository[]>('/template-repositories'),
  add: (input: { name: string; url: string; sha256?: string }) => http.post<TemplateRepository>('/template-repositories', input),
  check: (id: number) => http.post<TemplateRepository>(`/template-repositories/${id}/check`),
  review: (id: number) => http.get<RepositoryPending>(`/template-repositories/${id}/review`),
  approve: (id: number, sha256: string) => http.post<TemplateRepository>(`/template-repositories/${id}/approve`, { sha256 }),
  discard: (id: number) => http.post<TemplateRepository>(`/template-repositories/${id}/discard`),
  remove: (id: number) => http.delete(`/template-repositories/${id}`),
}

export const assetProvidersApi = {
  list: () => http.get<AssetProvider[]>('/asset-providers'),
  setKey: (name: string, key: string | null) => http.put<AssetProvider>(`/asset-providers/${name}/key`, { key }),
  lookup: (input: { provider: string; domain: string }) => http.post<ProviderLookupResult>(`/assets/providers/lookup`, input),
}

export const approvalsApi = {
  mode: () => http.get<{ mode: ApprovalMode }>('/agent-approvals/mode'),
  saveMode: (mode: ApprovalMode) => http.put<{ mode: ApprovalMode }>('/agent-approvals/mode', { mode }),
  list: (status?: string) => http.get<TestingApproval[]>('/agent-approvals', status ? { status } : {}),
  decide: (id: number, approve: boolean) => http.post<TestingApproval>(`/agent-approvals/${id}/decision`, { approve }),
}

export const pluginsApi = {
  list: () => http.get<Plugin[]>('/plugins'),
  contributions: (kind?: PluginKind) => http.get<PluginContribution[]>('/plugins/contributions', kind ? { kind } : {}),
  install: (file: File, signature?: File) => http.post<Plugin>('/plugins', fileForm(file, signature ? { signature } : {})),
  publishers: () => http.get<PluginPublisher[]>('/plugins/publishers'),
  addPublisher: (name: string, publicKey: string) => http.post<PluginPublisher>('/plugins/publishers', { name, public_key: publicKey }),
  removePublisher: (id: number) => http.delete(`/plugins/publishers/${id}`),
  policy: () => http.get<PluginPolicy>('/plugins/policy'),
  catalogs: () => http.get<PluginCatalog[]>('/plugins/catalogs'),
  addCatalog: (url: string) => http.post<PluginCatalog>('/plugins/catalogs', { url }),
  refreshCatalog: (id: number) => http.post<PluginCatalog>(`/plugins/catalogs/${id}/refresh`, {}),
  removeCatalog: (id: number) => http.delete(`/plugins/catalogs/${id}`),
  installFromCatalog: (id: number, pluginId: string) => http.post<Plugin>(`/plugins/catalogs/${id}/install`, { plugin_id: pluginId }),
  setPolicy: (requireSigned: boolean) => http.put<PluginPolicy>('/plugins/policy', { require_signed: requireSigned }),
  enable: (pluginId: string, permissions: PluginPermissionId[]) => http.post<Plugin>(`/plugins/${encodeURIComponent(pluginId)}/enable`, { permissions }),
  disable: (pluginId: string) => http.post<Plugin>(`/plugins/${encodeURIComponent(pluginId)}/disable`),
  pin: (pluginId: string, pinned: boolean) => http.patch<Plugin>(`/plugins/${encodeURIComponent(pluginId)}`, { pinned }),
  uninstall: (pluginId: string) => http.delete(`/plugins/${encodeURIComponent(pluginId)}`),
  render: (flowId: number, part: 'request' | 'response', plugin: string, renderer: string, reveal?: boolean) =>
    http.get<PluginRender>(`/flows/${flowId}/body/${part}/render`, { plugin, renderer, ...(typeof reveal === 'boolean' ? { reveal } : {}) }),
}

export const workflowsApi = {
  nodes: () => http.get<{ nodes: NodeSpec[]; events: string[] }>('/workflows/nodes'),
  templates: () => http.get<WorkflowTemplate[]>('/workflows/templates'),
  check: (input: WorkflowWrite) => http.post<{ problems: WorkflowProblem[] }>('/workflows/check', input),
  list: () => http.get<Workflow[]>(`/workflows`),
  create: (input: WorkflowWrite) => http.post<Workflow>(`/workflows`, input),
  fromTemplate: (key: string) => http.post<Workflow>(`/workflows/from-template/${encodeURIComponent(key)}`, {}),
  update: (id: number, input: Partial<WorkflowWrite>) => http.patch<Workflow>(`/workflows/${id}`, input),
  remove: (id: number) => http.delete(`/workflows/${id}`),
  versions: (id: number) => http.get<WorkflowVersion[]>(`/workflows/${id}/versions`),
  restore: (id: number, version: number) => http.post<Workflow>(`/workflows/${id}/versions/${version}/restore`, {}),
  runs: (id: number) => http.get<WorkflowRun[]>(`/workflows/${id}/runs`),
  start: (id: number, dryRun: boolean) => http.post<WorkflowRun>(`/workflows/${id}/runs`, { dry_run: dryRun }),
  run: (runId: number) => http.get<WorkflowRun>(`/workflow-runs/${runId}`),
  approve: (runId: number) => http.post<WorkflowRun>(`/workflow-runs/${runId}/approve`, {}),
  cancel: (runId: number) => http.post<WorkflowRun>(`/workflow-runs/${runId}/cancel`, {}),
  resume: (runId: number) => http.post<WorkflowRun>(`/workflow-runs/${runId}/resume`, {}),
}

export const referencesApi = {
  resolve: (texts: string[]) => http.post<{ results: NoteLink[][] }>(`/references/resolve`, { texts }),
}

export const webhooksApi = {
  events: () => http.get<WebhookEvent[]>('/webhooks/events'),
  list: () => http.get<Webhook[]>('/webhooks'),
  create: (input: WebhookInput) => http.post<WebhookSecret>('/webhooks', input),
  update: (id: number, input: Partial<WebhookInput> & { enabled?: boolean; }) => http.patch<Webhook>(`/webhooks/${id}`, input),
  rotate: (id: number) => http.post<WebhookSecret>(`/webhooks/${id}/rotate`),
  remove: (id: number) => http.delete(`/webhooks/${id}`),
  deliveries: (id: number) => http.get<WebhookDelivery[]>(`/webhooks/${id}/deliveries`),
  redeliver: (id: number, deliveryId: number) => http.post<WebhookDelivery>(`/webhooks/${id}/deliveries/${deliveryId}/redeliver`),
  ping: (id: number) => http.post<WebhookDelivery>(`/webhooks/${id}/ping`),
}

export const trackersApi = {
  list: () => http.get<Tracker[]>('/trackers'),
  create: (input: TrackerInput) => http.post<Tracker>('/trackers', input),
  remove: (id: number) => http.delete(`/trackers/${id}`),
  tickets: (findingId: number) => http.get<FindingTicket[]>(`/findings/${findingId}/tickets`),
  draft: (findingId: number, trackerId: number) => http.get<TicketDraft>(`/findings/${findingId}/tickets/draft`, { tracker_id: trackerId }),
  createTicket: (findingId: number, draft: TicketDraft) => http.post<FindingTicket>(`/findings/${findingId}/tickets`, draft),
  sync: (findingId: number, ticketId: number) => http.post<FindingTicket>(`/findings/${findingId}/tickets/${ticketId}/sync`),
}

export const plansApi = {
  list: () => http.get<Plan[]>('/operation-plans'),
  get: (id: number) => http.get<Plan>(`/operation-plans/${id}`),
  frontier: (id: number) => http.get<PlanFrontier>(`/operation-plans/${id}/frontier`),
  progress: (id: number) => http.get<PlanProgress>(`/operation-plans/${id}/progress`),
  attackPaths: (id: number) => http.get<AttackPaths>(`/operation-plans/${id}/attack-paths`),
}

export const integrationsApi = {
  list: () => http.get<Integration[]>('/integrations'),
  connectSlack: (input: SlackConnect) => http.put<Integration>('/integrations/slack', input),
  connectLinear: (input: LinearConnect) => http.put<Integration>('/integrations/linear', input),
  update: (kind: IntegrationKind, input: IntegrationUpdate) => http.patch<Integration>(`/integrations/${kind}`, input),
  disconnect: (kind: IntegrationKind) => http.delete(`/integrations/${kind}`),
  test: (kind: IntegrationKind) => http.post<IntegrationTest>(`/integrations/${kind}/test`),
  setup: (kind: IntegrationKind) => http.get<IntegrationSetup>(`/integrations/${kind}/setup`),
  places: (kind: IntegrationKind) => http.get<IntegrationPlace[]>(`/integrations/${kind}/places`),
  questions: (kind: IntegrationKind, limit = 30) => http.get<IntegrationQuestion[]>(`/integrations/${kind}/questions`, { limit }),
  draftIssue: (findingId: number, teamId: string) => http.get<LinearIssueDraft>('/integrations/linear/issues/draft', { finding_id: findingId, team_id: teamId }),
  createIssue: (input: LinearIssueCreate) => http.post<FindingTicket>('/integrations/linear/issues', input),
}
