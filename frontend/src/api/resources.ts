/**
 * Typed endpoint functions, one group per backend resource.
 */

import type { AccountInput, BountyAccount, BountyProgram, BountyProgramDetail, DirectoryQuery, ProgramPage, ScopeSnapshot, SyncResult } from './bountyTypes'
import type { ApprovalMode, TestingApproval } from './approvalTypes'
import type { Plugin, PluginCatalog, PluginContribution, PluginKind, PluginPermissionId, PluginPolicy, PluginPublisher, PluginRender } from './pluginTypes'
import type { Webhook, WebhookDelivery, WebhookEvent, WebhookInput, WebhookSecret } from './webhookTypes'
import type { ExecutiveSummary } from './executiveTypes'
import type { FindingTicket, TicketDraft, Tracker, TrackerInput } from './trackerTypes'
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
import type { ScanTraffic } from './trafficTypes'
import type { TeamAgent, TeamAgentInput, TeamRun, TeamRunInput, TeamRunSummary } from './teamTypes'
import type { Observations, TokenChecks } from './observationTypes'
import type { AssetCounts, AssetDetail, AssetGraph, AssetGraphQuery, AssetImportInput, AssetImportResult, AssetPage, AssetQuery, AssetReview, GraphView, GraphViewState, AssetProvider, ProviderLookupResult, RecheckPlan, RecheckRead } from './assetTypes'
import type { CollectionDetail, CollectionExport, CollectionItem, CollectionItemInput, RequestCollection } from './collectionTypes'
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
import type { AttachmentCreate, AttachmentKind, AttachmentUpdate, FileAttachment, FileCreate, FilePage, FilePreview, FileQuery, FileRevision, FileStats, FileText, FileUpdate, FileVerify, VaultFile } from './fileTypes'
import type { CaptureSettings, CaptureSettingsInput, FlowStats, PruneResult, RetentionLimits, RetentionPolicy, RetentionSettings, BodyStoreStats, BodyStoreVerify } from './captureTypes'
import type {
  Annotation, AnnotationBatchInput, AnnotationBatchResult, AnnotationInput, AnnotationKind, SavedView,
  SavedViewInput, Tag, TagInput,
} from './annotationTypes'
import type {
  DuplicateTarget, PayloadAppendInput, PayloadCategories, PayloadCollection, PayloadCollectionInput,
  PayloadImportPreview, PayloadImportRequest, PayloadImportResult, PayloadItem, PayloadItemChange,
  PayloadItemPage, PayloadNormalizeInput, PayloadSelection,
} from './payloadTypes'
import type {
  EngineInfo, ScanConfig, Finding, FindingInput, DuplicateGroup, ExportReview, FindingChange, ScanComparison, ScanSchedule, AppNotification, QuietHours, TemplateRepository, RepositoryPending, CveData, SignatureRevision, FindingImportInput, FindingImportResult, FindingPatch, FindingRequestItem, FlowDetail, FlowSummary, HostSummary,
  InterceptEdit, InterceptItemDetail, InterceptReleased, InterceptRule, InterceptState, ProxySettings,
  ProxySettingsInput, RedactionSettings, RedactionSettingsInput, UpstreamTls, UpstreamTlsInput, ProxyStatus, McpSwitch,
  ReplayInput, Scan, ScanDetail, ScanInput, Signature, SignatureDetail,
  AuthorizationDecision, Diagnostics, SequencerReport, SequencerSource, ScopeEntry, ScopeEntryInput, Engagement, EngagementRules, SafetyState, SetupState, SystemInfo, Target, TargetInput, TargetPatch, ValidationReport, Vault, VaultInput, WorkspaceUsage, ExecutionEnvironment, EnvironmentInput,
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

export const vaultsApi = {
  sample: () => http.post<Vault>('/vaults/sample'),
  executiveSummary: (vaultId: number) => http.get<ExecutiveSummary>(`/vaults/${vaultId}/executive-summary`),
  list: () => http.get<Vault[]>('/vaults'),
  get: (id: number) => http.get<Vault>(`/vaults/${id}`),
  create: (input: VaultInput) => http.post<Vault>('/vaults', input),
  update: (id: number, input: Partial<VaultInput>) => http.patch<Vault>(`/vaults/${id}`, input),
  dataPolicy: (id: number) => http.get<{ flow_days: number | null; secure_delete: boolean }>(`/vaults/${id}/data-policy`),
  setDataPolicy: (id: number, input: { flow_days: number | null; secure_delete: boolean }) => http.put<{ flow_days: number | null; secure_delete: boolean }>(`/vaults/${id}/data-policy`, input),
  remove: (id: number) => http.delete(`/vaults/${id}`),
  setAvatar: (id: number, data: string) => http.put<Vault>(`/vaults/${id}/avatar`, { data }),
  avatarFromProgram: (id: number) => http.post<Vault>(`/vaults/${id}/avatar/program`, {}),
  removeAvatar: (id: number) => http.delete<Vault>(`/vaults/${id}/avatar`),
}

export const sequencerApi = {
  analyze: (vaultId: number, input: { samples: string[] } | { source: SequencerSource }) =>
    http.post<SequencerReport>(`/vaults/${vaultId}/sequencer/analyze`, input),
}

/**
 * Request collections: named sets of request definitions, opened as
 * Repeater tabs (`docs/guides/collections.md`).
 */
export const collectionsApi = {
  list: (vaultId: number) => http.get<RequestCollection[]>(`/vaults/${vaultId}/collections`),
  create: (vaultId: number, input: { name: string; description?: string | null }) => http.post<RequestCollection>(`/vaults/${vaultId}/collections`, input),
  importOne: (vaultId: number, input: CollectionExport) => http.post<RequestCollection>(`/vaults/${vaultId}/collections/import`, input),
  get: (vaultId: number, id: number) => http.get<CollectionDetail>(`/vaults/${vaultId}/collections/${id}`),
  update: (vaultId: number, id: number, input: { name?: string; description?: string | null }) => http.patch<RequestCollection>(`/vaults/${vaultId}/collections/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/collections/${id}`),
  exportOne: (vaultId: number, id: number) => http.get<CollectionExport>(`/vaults/${vaultId}/collections/${id}/export`),
  addItem: (vaultId: number, id: number, input: CollectionItemInput) => http.post<CollectionItem>(`/vaults/${vaultId}/collections/${id}/items`, input),
  updateItem: (vaultId: number, id: number, itemId: number, input: Partial<CollectionItemInput> & { position?: number }) =>
    http.patch<CollectionItem>(`/vaults/${vaultId}/collections/${id}/items/${itemId}`, input),
  removeItem: (vaultId: number, id: number, itemId: number) => http.delete(`/vaults/${vaultId}/collections/${id}/items/${itemId}`),
}

/**
 * Session profiles: test identities applied to Repeater sends; values
 * are write-only (`docs/guides/session-profiles.md`).
 */
export const sessionProfilesApi = {
  list: (vaultId: number) => http.get<SessionProfile[]>(`/vaults/${vaultId}/session-profiles`),
  create: (vaultId: number, input: SessionProfileInput) => http.post<SessionProfile>(`/vaults/${vaultId}/session-profiles`, input),
  update: (vaultId: number, id: number, input: Partial<SessionProfileInput>) => http.patch<SessionProfile>(`/vaults/${vaultId}/session-profiles/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/session-profiles/${id}`),
  check: (vaultId: number, id: number) => http.post<SessionProfile>(`/vaults/${vaultId}/session-profiles/${id}/check`),
  login: (vaultId: number, id: number) => http.get<LoginRead>(`/vaults/${vaultId}/session-profiles/${id}/login`),
  saveLogin: (vaultId: number, id: number, input: LoginUpdate) => http.put<LoginRead>(`/vaults/${vaultId}/session-profiles/${id}/login`, input),
  draftLogin: (vaultId: number, id: number, flowIds: number[]) => http.post<LoginRead>(`/vaults/${vaultId}/session-profiles/${id}/login/draft`, { flow_ids: flowIds }),
  runLogin: (vaultId: number, id: number) => http.post<LoginRunRead>(`/vaults/${vaultId}/session-profiles/${id}/login/run`),
}

/**
 * The asset inventory: filtered pages, counts, review, sync from
 * recorded research (`docs/guides/assets.md`).
 */
export const assetsApi = {
  list: (vaultId: number, query: AssetQuery = {}) => http.get<AssetPage>(`/vaults/${vaultId}/assets`, { ...query }),
  counts: (vaultId: number) => http.get<AssetCounts>(`/vaults/${vaultId}/assets/counts`),
  get: (vaultId: number, id: number) => http.get<AssetDetail>(`/vaults/${vaultId}/assets/${id}`),
  review: (vaultId: number, ids: number[], review: AssetReview) => http.post<{ updated: number; ids: number[] }>(`/vaults/${vaultId}/assets/review`, { ids, review }),
  update: (vaultId: number, id: number, input: { review?: AssetReview; custom_fields?: Record<string, string>; note?: string | null; ownership?: string; ownership_method?: string | null; ownership_note?: string | null }) =>
    http.patch<AssetDetail>(`/vaults/${vaultId}/assets/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/assets/${id}`),
  sync: (vaultId: number) => http.post<{ created: number; pending_flows: number }>(`/vaults/${vaultId}/assets/sync`),
  graph: (vaultId: number, query: AssetGraphQuery = {}) => http.get<AssetGraph>(`/vaults/${vaultId}/assets/graph`, { ...query }),
  graphViews: (vaultId: number) => http.get<GraphView[]>(`/vaults/${vaultId}/assets/graph/views`),
  saveGraphView: (vaultId: number, input: { name: string; state: GraphViewState }) => http.post<GraphView>(`/vaults/${vaultId}/assets/graph/views`, input),
  updateGraphView: (vaultId: number, id: number, input: { name?: string; state?: GraphViewState }) => http.patch<GraphView>(`/vaults/${vaultId}/assets/graph/views/${id}`, input),
  deleteGraphView: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/assets/graph/views/${id}`),
  importInventory: (vaultId: number, input: AssetImportInput) => http.post<AssetImportResult>(`/vaults/${vaultId}/assets/import`, input),
  introspect: (vaultId: number, url: string) => http.post<{ flow_id: number; status_code: number | null; imported: AssetImportResult | null; reason: string | null }>(`/vaults/${vaultId}/assets/graphql-introspection`, { url }),
  subdomains: (vaultId: number) => http.post<{ domains: string[]; tried: number; found: string[]; wildcard: string[]; imported: AssetImportResult | null }>(`/vaults/${vaultId}/assets/subdomains`, {}),
  certificates: (vaultId: number) => http.post<{ certificates: { host: string; port: number; subject: string; issuer: string; not_after: string; names: string[] }[]; skipped: { host: string; reason: string }[]; created: number }>(`/vaults/${vaultId}/assets/certificates`, {}),
  websockets: (vaultId: number) => http.post<{ found: { host: string; url: string; protocol?: string | null }[]; skipped: { host: string; reason: string }[]; tried: number; created: number }>(`/vaults/${vaultId}/assets/websockets`, {}),
  recheck: (vaultId: number) => http.get<RecheckRead>(`/vaults/${vaultId}/assets/recheck`),
  saveRecheck: (vaultId: number, plan: RecheckPlan) => http.put<RecheckRead>(`/vaults/${vaultId}/assets/recheck`, plan),
  runRecheck: (vaultId: number) => http.post<RecheckRead>(`/vaults/${vaultId}/assets/recheck/run`, {}),
  probe: (vaultId: number) => http.post<{ answered: { host: string; url: string; status: number }[]; failed: { host: string; reason: string }[]; synced: { created: number } }>(`/vaults/${vaultId}/assets/probe`, {}),
  ports: (vaultId: number) => http.post<{ scanned: string[]; open: number; ports: number; skipped: { host: string; reason: string }[]; imported: AssetImportResult | null }>(`/vaults/${vaultId}/assets/ports`, {}),
  scripts: (vaultId: number) => http.post<{ scripts: number; endpoints: number; created: number }>(`/vaults/${vaultId}/assets/scripts`),
  resolve: (vaultId: number, names?: string[]) => http.post<{ resolved: string[]; failed: string[]; records: string[]; imported: AssetImportResult | null }>(`/vaults/${vaultId}/assets/resolve`, names ? { names } : {}),
}

/**
 * The research browser of a vault: a dedicated, proxied browser
 * (`docs/guides/research-browser.md`).
 */
export const browserApi = {
  status: () => http.get<BrowserStatus>('/browser'),
  launch: (vaultId: number) => http.post<BrowserSession>(`/vaults/${vaultId}/browser`),
  stop: (vaultId: number) => http.delete(`/vaults/${vaultId}/browser`),
  deleteProfile: (vaultId: number) => http.delete(`/vaults/${vaultId}/browser/profile`),
  pages: (vaultId: number) => http.get<BrowserPage[]>(`/vaults/${vaultId}/browser/pages`),
  screenshot: (vaultId: number, capture: BrowserCapture) => http.post<BrowserCaptureRead>(`/vaults/${vaultId}/browser/screenshots`, capture),
}

/**
 * Sessions of the research browser: who drives them, the live view, and
 * the steps taken.
 */
export const driveApi = {
  state: (vaultId: number) => http.get<BrowserDrive>(`/vaults/${vaultId}/browser/sessions`),
  openSession: (vaultId: number, input: { name?: string; profile_id?: number }) => http.post<BrowserSeat>(`/vaults/${vaultId}/browser/sessions`, input),
  closeSession: (vaultId: number, name: string) => http.delete(`/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}`),
  control: (vaultId: number, name: string, holder: 'user' | null) => http.post<BrowserSeat>(`/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}/control`, { holder }),
  open: (vaultId: number, name: string, url: string) => http.post<BrowserResult>(`/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}/open`, { url }),
  act: (vaultId: number, name: string, action: BrowserAction) => http.post<BrowserResult>(`/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}/act`, { action }),
  screen: async (vaultId: number, name: string, view: { width: number; height: number; scale: number }) =>
    (await fetchBlob(`${API_BASE}/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}/screen` + `?width=${view.width}&height=${view.height}&scale=${view.scale}`)).blob,
  input: (vaultId: number, name: string, event: BrowserInputEvent) => http.post(`/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}/input`, event),
  saveAccount: (vaultId: number, name: string, input: { name?: string; profile_id?: number }) => http.post<SessionProfile>(`/vaults/${vaultId}/browser/sessions/${encodeURIComponent(name)}/account`, input),
  steps: (vaultId: number, limit = 60) => http.get<BrowserStep[]>(`/vaults/${vaultId}/browser/steps`, { limit }),
  picture: async (vaultId: number, stepId: number) => (await fetchBlob(`${API_BASE}/vaults/${vaultId}/browser/steps/${stepId}/picture`)).blob,
  evidence: (vaultId: number, stepId: number, findingId: number) => http.post<BrowserEvidence>(`/vaults/${vaultId}/browser/steps/${stepId}/evidence`, { finding_id: findingId }),
  prove: (vaultId: number, findingId: number) => http.post<BrowserProof>(`/vaults/${vaultId}/findings/${findingId}/browser-proof`),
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
  useProgram: (id: number, vaultId: number) => http.put<BountyProgram>(`/bounty/programs/${id}/workspace`, { vault_id: vaultId, confirm: true }),
  leaveProgram: (id: number) => http.delete<BountyProgram>(`/bounty/programs/${id}/workspace`),
}

export const teamApi = {
  agents: () => http.get<TeamAgent[]>('/team/agents'),
  addAgent: (input: TeamAgentInput) => http.post<TeamAgent>('/team/agents', input),
  saveAgent: (id: number, input: Partial<TeamAgentInput>) => http.patch<TeamAgent>(`/team/agents/${id}`, input),
  removeAgent: (id: number) => http.delete(`/team/agents/${id}`),
  restore: () => http.post<TeamAgent[]>('/team/agents/restore'),
  runs: (vaultId: number) => http.get<TeamRunSummary[]>(`/vaults/${vaultId}/team/runs`),
  start: (vaultId: number, input: TeamRunInput) => http.post<TeamRun>(`/vaults/${vaultId}/team/runs`, input),
  run: (vaultId: number, id: number) => http.get<TeamRun>(`/vaults/${vaultId}/team/runs/${id}`),
  stop: (vaultId: number, id: number) => http.post<TeamRun>(`/vaults/${vaultId}/team/runs/${id}/stop`),
  say: (vaultId: number, id: number, text: string, to: string) => http.post<TeamRun>(`/vaults/${vaultId}/team/runs/${id}/messages`, { text, to }),
  record: (vaultId: number, id: number, claimId: number) => http.post<{ finding_id: number }>(`/vaults/${vaultId}/team/runs/${id}/claims/${claimId}/finding`),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/team/runs/${id}`),
}

/**
 * What a scan's research thought and did, and the user's say in it.
 */
export const researchApi = {
  model: () => http.get<ResearchModel>('/scan-research-model'),
  setModel: (input: ResearchModelInput) => http.put<ResearchModel>('/scan-research-model', input),
  get: (vaultId: number, scanId: number) => http.get<ScanResearch>(`/vaults/${vaultId}/scans/${scanId}/research`),
  say: (vaultId: number, scanId: number, text: string) => http.post<ScanResearch>(`/vaults/${vaultId}/scans/${scanId}/research/messages`, { text }),
  change: (vaultId: number, scanId: number, id: number, action: 'next' | 'drop') => http.patch<ScanResearch>(`/vaults/${vaultId}/scans/${scanId}/research/hypotheses/${id}`, { action }),
  answer: (vaultId: number, scanId: number, id: number, text: string) => http.post<ScanResearch>(`/vaults/${vaultId}/scans/${scanId}/research/hypotheses/${id}/answer`, { text }),
}

/**
 * What recorded traffic shows; nothing is sent.
 */
export const observationsApi = {
  list: (vaultId: number) => http.get<Observations>(`/vaults/${vaultId}/observations`),
  record: (vaultId: number, kind: string, host: string) => http.post<{ finding_id: number; title: string }>(`/vaults/${vaultId}/observations/finding`, { kind, host }),
  tokens: (vaultId: number, flowId: number) => http.post<TokenChecks>(`/vaults/${vaultId}/observations/tokens`, { flow_id: flowId }),
}

export const scopeApi = {
  list: (vaultId: number) => http.get<ScopeEntry[]>(`/vaults/${vaultId}/scope/entries`),
  add: (vaultId: number, entry: ScopeEntryInput) => http.post<ScopeEntry>(`/vaults/${vaultId}/scope/entries`, entry),
  update: (vaultId: number, entryId: number, changes: Partial<ScopeEntryInput>) => http.patch<ScopeEntry>(`/vaults/${vaultId}/scope/entries/${entryId}`, changes),
  remove: (vaultId: number, entryId: number) => http.delete(`/vaults/${vaultId}/scope/entries/${entryId}`),
}

export const engagementApi = {
  get: (vaultId: number) => http.get<Engagement>(`/vaults/${vaultId}/engagement`),
  update: (vaultId: number, rules: EngagementRules) => http.put<Engagement>(`/vaults/${vaultId}/engagement`, rules),
  decisions: (vaultId: number, outcome?: 'allowed' | 'refused', limit = 20) =>
    http.get<AuthorizationDecision[]>(`/vaults/${vaultId}/engagement/decisions`, { outcome, limit }),
}

export const targetsApi = {
  list: (vaultId: number) => http.get<Target[]>(`/vaults/${vaultId}/targets`),
  create: (vaultId: number, input: TargetInput) => http.post<Target>(`/vaults/${vaultId}/targets`, input),
  update: (vaultId: number, id: number, input: TargetPatch) =>
    http.patch<Target>(`/vaults/${vaultId}/targets/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/targets/${id}`),
}

export const findingsApi = {
  acceptRisk: (vaultId: number, id: number, input: { reason: string; approved_by: string; until: string }) =>
    http.post<Finding>(`/vaults/${vaultId}/findings/${id}/risk-acceptance`, input),
  revokeRisk: (vaultId: number, id: number) => http.delete<Finding>(`/vaults/${vaultId}/findings/${id}/risk-acceptance`),
  reportDraft: (vaultId: number, id: number) => http.get<ReportDraft>(`/vaults/${vaultId}/findings/${id}/report-draft`),
  updateReportDraft: (vaultId: number, id: number, input: ReportDraftInput) => http.patch<ReportDraft>(`/vaults/${vaultId}/findings/${id}/report-draft`, input),
  handOffReportDraft: (vaultId: number, id: number) => http.post<ReportDraft>(`/vaults/${vaultId}/findings/${id}/report-draft/hand-off`, { confirm: true }),
  cve: (vaultId: number, id: number, refresh = false) => http.get<CveData>(`/vaults/${vaultId}/findings/${id}/cve`, refresh ? { refresh: true } : {}),
  list: (vaultId: number, query: FindingQuery = {}) =>
    http.get<Finding[]>(`/vaults/${vaultId}/findings`, { ...query }),
  create: (vaultId: number, input: FindingInput) => http.post<Finding>(`/vaults/${vaultId}/findings`, input),
  update: (vaultId: number, id: number, input: FindingPatch) =>
    http.patch<Finding>(`/vaults/${vaultId}/findings/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/findings/${id}`),
  history: (vaultId: number, id: number) => http.get<FindingChange[]>(`/vaults/${vaultId}/findings/${id}/history`),
  reviewExport: (vaultId: number, query: Record<string, string>) => http.get<ExportReview>(`/vaults/${vaultId}/findings/export/review`, { ...query }),
  importFindings: (vaultId: number, input: FindingImportInput) => http.post<FindingImportResult>(`/vaults/${vaultId}/findings/import`, input),
  requests: (vaultId: number, id: number) => http.get<FindingRequestItem[]>(`/vaults/${vaultId}/findings/${id}/requests`),
  linkRequest: (vaultId: number, id: number, flowId: number, note: string | null) =>
    http.post<FindingRequestItem[]>(`/vaults/${vaultId}/findings/${id}/requests`, { flow_id: flowId, note }),
  unlinkRequest: (vaultId: number, id: number, flowId: number) => http.delete<FindingRequestItem[]>(`/vaults/${vaultId}/findings/${id}/requests/${flowId}`),
  duplicates: (vaultId: number) => http.get<DuplicateGroup[]>(`/vaults/${vaultId}/findings/duplicates`),
  merge: (vaultId: number, id: number, intoId: number) => http.post<Finding>(`/vaults/${vaultId}/findings/${id}/merge`, { into_id: intoId }),
  split: (vaultId: number, id: number) => http.post<Finding>(`/vaults/${vaultId}/findings/${id}/split`),
  batch: (vaultId: number, input: { ids: number[]; status?: FindingPatch['status']; severity?: FindingPatch['severity']; assignee?: string }) =>
    http.post<{ updated: number }>(`/vaults/${vaultId}/findings/batch`, input),
}

export const scansApi = {
  engines: () => http.get<EngineInfo[]>('/engines'),
  list: (vaultId: number) => http.get<Scan[]>(`/vaults/${vaultId}/scans`),
  get: (vaultId: number, id: number) => http.get<ScanDetail>(`/vaults/${vaultId}/scans/${id}`),
  create: (vaultId: number, input: ScanInput) => http.post<Scan>(`/vaults/${vaultId}/scans`, input),
  pause: (vaultId: number, id: number) => http.post<Scan>(`/vaults/${vaultId}/scans/${id}/pause`),
  resume: (vaultId: number, id: number) => http.post<Scan>(`/vaults/${vaultId}/scans/${id}/resume`),
  cancel: (vaultId: number, id: number) => http.post<Scan>(`/vaults/${vaultId}/scans/${id}/cancel`),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/scans/${id}`),
  traffic: (vaultId: number, id: number) => http.get<ScanTraffic>(`/vaults/${vaultId}/scans/${id}/traffic`),
  compare: (vaultId: number, id: number, otherId?: number) => http.get<ScanComparison>(`/vaults/${vaultId}/scans/${id}/compare`, { other_id: otherId }),
  rerun: (vaultId: number, id: number) => http.post<Scan>(`/vaults/${vaultId}/scans/${id}/rerun`),
  schedules: (vaultId: number) => http.get<ScanSchedule[]>(`/vaults/${vaultId}/scan-schedules`),
  createSchedule: (vaultId: number, input: { target_id: number; url?: string | null; config: unknown; every_hours: number; name?: string }) =>
    http.post<ScanSchedule>(`/vaults/${vaultId}/scan-schedules`, input),
  updateSchedule: (vaultId: number, id: number, input: { enabled?: boolean; every_hours?: number; name?: string }) =>
    http.patch<ScanSchedule>(`/vaults/${vaultId}/scan-schedules/${id}`, input),
  defaults: () => http.get<ScanConfig>('/scan-defaults'),
  setDefaults: (input: ScanConfig) => http.put<ScanConfig>('/scan-defaults', input),
  retention: () => http.get<{ days: number | null; keep_latest: number }>('/scan-retention'),
  setRetention: (input: { days: number | null; keep_latest: number }) => http.put<{ days: number | null; keep_latest: number }>('/scan-retention', input),
  runSchedule: (vaultId: number, id: number) => http.post<ScanSchedule>(`/vaults/${vaultId}/scan-schedules/${id}/run`),
  deleteSchedule: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/scan-schedules/${id}`),
}

export const signaturesApi = {
  list: (query: SignatureQuery = {}) => http.get<Signature[]>('/signatures', { ...query }),
  get: (id: number) => http.get<SignatureDetail>(`/signatures/${id}`),
  validate: (template: string) => http.post<ValidationReport>('/signatures/validate', { template }),
  create: (template: string) => http.post<SignatureDetail>('/signatures', { template }),
  update: (id: number, input: { template?: string; is_active?: boolean }) =>
    http.patch<SignatureDetail>(`/signatures/${id}`, input),
  remove: (id: number) => http.delete(`/signatures/${id}`),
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
  start: (vaultId: number) => http.post<ProxyStatus>('/proxy/start', { vault_id: vaultId }),
  stop: () => http.post<ProxyStatus>('/proxy/stop'),
  setVault: (vaultId: number) => http.put<ProxyStatus>('/proxy/vault', { vault_id: vaultId }),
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
  flows: (vaultId: number, query: FlowQuery = {}) =>
    http.get<FlowSummary[]>(`/vaults/${vaultId}/flows`, { ...query }),
  flow: (vaultId: number, id: number) => http.get<FlowDetail>(`/vaults/${vaultId}/flows/${id}`),
  hosts: (vaultId: number) => http.get<HostSummary[]>(`/vaults/${vaultId}/flows/hosts`),
  importHar: (vaultId: number, file: File, options: HarImportOptions) =>
    http.post<HarImportResult>(`/vaults/${vaultId}/flows/import`, fileForm(file), { ...options }),
  clear: (vaultId: number) => http.delete<FlowClearResult>(`/vaults/${vaultId}/flows`),
  deleteFlow: (vaultId: number, id: number) => http.delete<FlowDeleteResult>(`/vaults/${vaultId}/flows/${id}`),
  deleteFlows: (vaultId: number, ids: number[]) => http.post<FlowDeleteResult>(`/vaults/${vaultId}/flows/delete`, { ids }),
  replay: (vaultId: number, input: ReplayInput) => http.post<FlowDetail>(`/vaults/${vaultId}/replay`, input),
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
 * Payload library through a vault's tree, which reaches the vault's own
 * collections and the global ones. The global tree is used to create a
 * global collection.
 */
export const payloadsApi = {
  collections: (vaultId: number, query: PayloadListQuery = {}) =>
    http.get<PayloadCollection[]>(`/vaults/${vaultId}/payloads/collections`, { ...query }),
  create: (vaultId: number, input: PayloadCollectionInput) =>
    http.post<PayloadCollection>(`/vaults/${vaultId}/payloads/collections`, input),
  createGlobal: (input: PayloadCollectionInput) => http.post<PayloadCollection>('/payloads/collections', input),
  categories: (vaultId: number) => http.get<PayloadCategories>(`/vaults/${vaultId}/payloads/categories`),
  update: (vaultId: number, id: number, input: PayloadCollectionInput) =>
    http.patch<PayloadCollection>(`/vaults/${vaultId}/payloads/collections/${id}`, input),
  duplicate: (vaultId: number, id: number, target: DuplicateTarget, name?: string) =>
    http.post<PayloadCollection>(`/vaults/${vaultId}/payloads/collections/${id}/duplicate`, { target, name }),
  archive: (vaultId: number, id: number) => http.post<PayloadCollection>(`/vaults/${vaultId}/payloads/collections/${id}/archive`),
  restore: (vaultId: number, id: number) => http.post<PayloadCollection>(`/vaults/${vaultId}/payloads/collections/${id}/restore`),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/payloads/collections/${id}`),
  items: (vaultId: number, id: number, cursor: string | null = null, limit = 500, search: string | null = null) =>
    http.get<PayloadItemPage>(`/vaults/${vaultId}/payloads/collections/${id}/items`, { cursor, limit, search }),
  append: (vaultId: number, id: number, input: PayloadAppendInput) =>
    http.post<PayloadItemChange>(`/vaults/${vaultId}/payloads/collections/${id}/items`, input),
  editItem: (vaultId: number, id: number, itemId: number, value: string) =>
    http.patch<PayloadItem>(`/vaults/${vaultId}/payloads/collections/${id}/items/${itemId}`, { value }),
  removeItems: (vaultId: number, id: number, selection: PayloadSelection) =>
    http.post<PayloadItemChange>(`/vaults/${vaultId}/payloads/collections/${id}/items/delete`, selection),
  normalize: (vaultId: number, id: number, input: PayloadNormalizeInput) =>
    http.post<PayloadItemChange>(`/vaults/${vaultId}/payloads/collections/${id}/items/normalize`, input),
  preview: (vaultId: number, input: PayloadImportRequest & { collection_id?: number; preview_items?: number }) =>
    http.post<PayloadImportPreview>(`/vaults/${vaultId}/payloads/import/preview`, input),
  importItems: (vaultId: number, id: number, input: PayloadImportRequest & { mode: 'append' | 'replace' }) =>
    http.post<PayloadImportResult>(`/vaults/${vaultId}/payloads/collections/${id}/import`, input),
}

export const captureApi = {
  settings: () => http.get<CaptureSettings>('/proxy/capture'),
  save: (input: CaptureSettingsInput) => http.put<CaptureSettings>('/proxy/capture', input),
  retention: () => http.get<RetentionSettings>('/proxy/retention'),
  saveRetention: (policy: RetentionPolicy) => http.put<RetentionSettings>('/proxy/retention', policy),
  stats: (vaultId: number) => http.get<FlowStats>(`/vaults/${vaultId}/flows/stats`),
  prune: (vaultId: number, dryRun: boolean, limits?: RetentionLimits) =>
    http.post<PruneResult>(`/vaults/${vaultId}/flows/prune`, { dry_run: dryRun, limits }),
  bodies: () => http.get<BodyStoreStats>('/proxy/bodies'),
  verifyBodies: () => http.post<BodyStoreVerify>('/proxy/bodies/verify'),
}

export const wsApi = {
  frames: (vaultId: number, flowId: number, query: WsFrameQuery = {}) =>
    http.get<WsFramePage>(`/vaults/${vaultId}/flows/${flowId}/frames`, { ...query }),
  frame: (vaultId: number, flowId: number, seq: number) =>
    http.get<WsFrame>(`/vaults/${vaultId}/flows/${flowId}/frames/${seq}`),
}

export const annotationsApi = {
  tags: (vaultId: number) => http.get<Tag[]>(`/vaults/${vaultId}/tags`),
  createTag: (vaultId: number, input: TagInput) => http.post<Tag>(`/vaults/${vaultId}/tags`, input),
  updateTag: (vaultId: number, id: number, input: TagInput) => http.patch<Tag>(`/vaults/${vaultId}/tags/${id}`, input),
  deleteTag: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/tags/${id}`),
  list: (vaultId: number, kind: AnnotationKind, ids: number[]) =>
    http.get<Annotation[]>(`/vaults/${vaultId}/annotations`, { kind, ids }),
  byTag: (vaultId: number, tagId: number, beforeId?: number) =>
    http.get<Annotation[]>(`/vaults/${vaultId}/annotations`, { tag: [tagId], before_id: beforeId, limit: 1000 }),
  set: (vaultId: number, kind: AnnotationKind, id: number, input: AnnotationInput) =>
    http.put<Annotation>(`/vaults/${vaultId}/annotations/${kind}/${id}`, input),
  batch: (vaultId: number, input: AnnotationBatchInput) => http.post<AnnotationBatchResult>(`/vaults/${vaultId}/annotations/batch`, input),
  views: (vaultId: number) => http.get<SavedView[]>(`/vaults/${vaultId}/views`, { module: 'history' }),
  createView: (vaultId: number, input: SavedViewInput) => http.post<SavedView>(`/vaults/${vaultId}/views`, { module: 'history', ...input }),
  updateView: (vaultId: number, id: number, input: SavedViewInput) => http.patch<SavedView>(`/vaults/${vaultId}/views/${id}`, input),
  deleteView: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/views/${id}`),
}

export const intruderApi = {
  list: (vaultId: number) => http.get<AttackSummary[]>(`/vaults/${vaultId}/attacks`),
  create: (vaultId: number, input: AttackCreate) => http.post<Attack>(`/vaults/${vaultId}/attacks`, input),
  positions: (vaultId: number, template: string) => http.post<PositionsPreview>(`/vaults/${vaultId}/attacks/positions`, { template }),
  get: (vaultId: number, id: number) => http.get<Attack>(`/vaults/${vaultId}/attacks/${id}`),
  update: (vaultId: number, id: number, input: AttackUpdate) => http.patch<Attack>(`/vaults/${vaultId}/attacks/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/attacks/${id}`),
  estimate: (vaultId: number, id: number) => http.post<AttackEstimate>(`/vaults/${vaultId}/attacks/${id}/estimate`),
  start: (vaultId: number, id: number) => http.post<Attack>(`/vaults/${vaultId}/attacks/${id}/start`),
  pause: (vaultId: number, id: number) => http.post<Attack>(`/vaults/${vaultId}/attacks/${id}/pause`),
  resume: (vaultId: number, id: number) => http.post<Attack>(`/vaults/${vaultId}/attacks/${id}/resume`),
  cancel: (vaultId: number, id: number) => http.post<Attack>(`/vaults/${vaultId}/attacks/${id}/cancel`),
  results: (vaultId: number, id: number, query: ResultQuery = {}) =>
    http.get<ResultPage>(`/vaults/${vaultId}/attacks/${id}/results`, { ...query }),
  result: (vaultId: number, id: number, index: number) =>
    http.get<AttackResultDetail>(`/vaults/${vaultId}/attacks/${id}/results/${index}`),
  original: (vaultId: number, id: number) =>
    http.get<AttackResultDetail>(`/vaults/${vaultId}/attacks/${id}/results/original`),
  saveResult: (vaultId: number, id: number, index: number) =>
    http.post<FlowDetail>(`/vaults/${vaultId}/attacks/${id}/results/${index}/save`),
  settings: () => http.get<IntruderSettings>('/settings/intruder'),
  saveSettings: (input: IntruderSettings) => http.put<IntruderSettings>('/settings/intruder', input),
}

export const repeaterApi = {
  tabs: (vaultId: number, closed = false) =>
    http.get<TabSummary[]>(`/vaults/${vaultId}/repeater/tabs`, { closed, limit: closed ? 20 : undefined }),
  create: (vaultId: number, input: TabCreate) => http.post<TabRead>(`/vaults/${vaultId}/repeater/tabs`, input),
  reorder: (vaultId: number, ids: number[]) => http.post<TabSummary[]>(`/vaults/${vaultId}/repeater/tabs/reorder`, { ids }),
  tab: (vaultId: number, id: number) => http.get<TabRead>(`/vaults/${vaultId}/repeater/tabs/${id}`),
  update: (vaultId: number, id: number, input: TabUpdate) => http.patch<TabRead>(`/vaults/${vaultId}/repeater/tabs/${id}`, input),
  duplicate: (vaultId: number, id: number) => http.post<TabRead>(`/vaults/${vaultId}/repeater/tabs/${id}/duplicate`),
  close: (vaultId: number, id: number) => http.post<TabRead>(`/vaults/${vaultId}/repeater/tabs/${id}/close`),
  reopen: (vaultId: number, id: number) => http.post<TabRead>(`/vaults/${vaultId}/repeater/tabs/${id}/reopen`),
  send: (vaultId: number, id: number, raw: string) => http.post<SendResult>(`/vaults/${vaultId}/repeater/tabs/${id}/send`, { raw }),
  cancel: (vaultId: number, id: number) => http.post<CancelResult>(`/vaults/${vaultId}/repeater/tabs/${id}/cancel`),
  sends: (vaultId: number, id: number, beforeId?: number) =>
    http.get<SendPage>(`/vaults/${vaultId}/repeater/tabs/${id}/sends`, { before_id: beforeId, limit: 50 }),
  sendDetail: (vaultId: number, id: number, sendId: number) => http.get<SendRead>(`/vaults/${vaultId}/repeater/tabs/${id}/sends/${sendId}`),
  noteSend: (vaultId: number, id: number, sendId: number, note: string | null) =>
    http.patch<SendRead>(`/vaults/${vaultId}/repeater/tabs/${id}/sends/${sendId}`, { note }),
  restore: (vaultId: number, id: number, sendId: number) => http.post<TabRead>(`/vaults/${vaultId}/repeater/tabs/${id}/sends/${sendId}/restore`),
}

/**
 * Comparer: the working comparison the interface fills and saved
 * comparisons. Diffs are computed in the interface from the two flows.
 */
export const comparerApi = {
  list: (vaultId: number) => http.get<Comparison[]>(`/vaults/${vaultId}/comparisons`),
  create: (vaultId: number, input: ComparisonCreate) => http.post<Comparison>(`/vaults/${vaultId}/comparisons`, input),
  working: (vaultId: number) => http.get<Comparison | null>(`/vaults/${vaultId}/comparisons/working`),
  saveWorking: (vaultId: number, input: WorkingUpdate) => http.put<Comparison>(`/vaults/${vaultId}/comparisons/working`, input),
  get: (vaultId: number, id: number) => http.get<Comparison>(`/vaults/${vaultId}/comparisons/${id}`),
  update: (vaultId: number, id: number, input: ComparisonUpdate) => http.patch<Comparison>(`/vaults/${vaultId}/comparisons/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/comparisons/${id}`),
}

export const reconApi = {
  list: (vaultId: number) => http.get<ReconSummary[]>(`/vaults/${vaultId}/recon`),
  start: (vaultId: number, input: { host: string; active: boolean }) => http.post<ReconRun>(`/vaults/${vaultId}/recon`, input),
  get: (vaultId: number, id: number) => http.get<ReconRun>(`/vaults/${vaultId}/recon/${id}`),
  cancel: (vaultId: number, id: number) => http.post<ReconRun>(`/vaults/${vaultId}/recon/${id}/cancel`),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/recon/${id}`),
  recordFinding: (vaultId: number, id: number, check: string) => http.post<ReconFinding>(`/vaults/${vaultId}/recon/${id}/findings`, { check }),
}

export const accessApi = {
  preview: (vaultId: number, input: AccessSelection) => http.post<AccessPreview>(`/vaults/${vaultId}/access-checks/preview`, input),
  list: (vaultId: number) => http.get<AccessCheckSummary[]>(`/vaults/${vaultId}/access-checks`),
  create: (vaultId: number, input: AccessCheckCreate) => http.post<AccessCheck>(`/vaults/${vaultId}/access-checks`, input),
  get: (vaultId: number, id: number) => http.get<AccessCheck>(`/vaults/${vaultId}/access-checks/${id}`),
  update: (vaultId: number, id: number, input: AccessCheckUpdate) => http.patch<AccessCheck>(`/vaults/${vaultId}/access-checks/${id}`, input),
  cancel: (vaultId: number, id: number) => http.post<AccessCheckSummary>(`/vaults/${vaultId}/access-checks/${id}/cancel`),
  rerun: (vaultId: number, id: number) => http.post<AccessCheck>(`/vaults/${vaultId}/access-checks/${id}/rerun`),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/access-checks/${id}`),
  recordFinding: (vaultId: number, id: number, rowId: number, account: string | null) =>
    http.post<AccessFinding>(`/vaults/${vaultId}/access-checks/${id}/rows/${rowId}/finding`, { account }),
  markExpected: (vaultId: number, id: number, rowId: number) =>
    http.post<AccessRow>(`/vaults/${vaultId}/access-checks/${id}/rows/${rowId}/expected`),
  clearExpected: (vaultId: number, id: number, rowId: number) =>
    http.delete<AccessRow>(`/vaults/${vaultId}/access-checks/${id}/rows/${rowId}/expected`),
  expectations: (vaultId: number) => http.get<AccessExpectation[]>(`/vaults/${vaultId}/access-expectations`),
  forgetExpectation: (vaultId: number, expectationId: number) => http.delete(`/vaults/${vaultId}/access-expectations/${expectationId}`),
}

export const notesApi = {
  list: (vaultId: number, query: NoteListQuery = {}) => http.get<NotePage>(`/vaults/${vaultId}/notes`, { ...query }),
  create: (vaultId: number, input: NoteInput) => http.post<Note>(`/vaults/${vaultId}/notes`, input),
  templates: (vaultId: number) => http.get<NoteTemplate[]>(`/vaults/${vaultId}/notes/templates`),
  get: (vaultId: number, id: number) => http.get<Note>(`/vaults/${vaultId}/notes/${id}`),
  update: (vaultId: number, id: number, input: NoteInput) => http.patch<Note>(`/vaults/${vaultId}/notes/${id}`, input),
  archive: (vaultId: number, id: number) => http.post<Note>(`/vaults/${vaultId}/notes/${id}/archive`),
  restore: (vaultId: number, id: number) => http.post<Note>(`/vaults/${vaultId}/notes/${id}/restore`),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/notes/${id}`),
  revisions: (vaultId: number, id: number) => http.get<NoteRevisionSummary[]>(`/vaults/${vaultId}/notes/${id}/revisions`),
  revision: (vaultId: number, id: number, revisionId: number) => http.get<NoteRevision>(`/vaults/${vaultId}/notes/${id}/revisions/${revisionId}`),
  restoreRevision: (vaultId: number, id: number, revisionId: number) => http.post<Note>(`/vaults/${vaultId}/notes/${id}/revisions/${revisionId}/restore`),
  graph: (vaultId: number, archived = false) => http.get<NoteGraph>(`/vaults/${vaultId}/notes/graph`, { archived }),
  backlinks: (vaultId: number, kind: string, id: number) => http.get<NoteBacklinks>(`/vaults/${vaultId}/notes/backlinks`, { kind, id }),
  folders: (vaultId: number) => http.get<NoteFolder[]>(`/vaults/${vaultId}/notes/folders`),
  createFolder: (vaultId: number, input: NoteFolderInput) => http.post<NoteFolder>(`/vaults/${vaultId}/notes/folders`, input),
  updateFolder: (vaultId: number, id: number, input: NoteFolderInput) => http.patch<NoteFolder>(`/vaults/${vaultId}/notes/folders/${id}`, input),
  removeFolder: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/notes/folders/${id}`),
}

/**
 * Report Studio. Exports are downloads built from `API_BASE` where they
 * are made (`utils/reports/exportUrl.ts`).
 */
export const reportsApi = {
  list: (vaultId: number) => http.get<ReportSummary[]>(`/vaults/${vaultId}/reports`),
  create: (vaultId: number, input: ReportCreate) => http.post<Report>(`/vaults/${vaultId}/reports`, input),
  templates: (vaultId: number) => http.get<ReportTemplate[]>(`/vaults/${vaultId}/reports/templates`),
  get: (vaultId: number, id: number) => http.get<Report>(`/vaults/${vaultId}/reports/${id}`),
  update: (vaultId: number, id: number, input: ReportUpdate) => http.patch<Report>(`/vaults/${vaultId}/reports/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/reports/${id}`),
  status: (vaultId: number, id: number, status: string, force = false) => http.post<Report>(`/vaults/${vaultId}/reports/${id}/status`, { status, force }),
  addSection: (vaultId: number, id: number, input: SectionCreate) => http.post<ReportSection>(`/vaults/${vaultId}/reports/${id}/sections`, input),
  reorder: (vaultId: number, id: number, sectionIds: number[]) => http.put<Report>(`/vaults/${vaultId}/reports/${id}/sections/order`, { section_ids: sectionIds }),
  updateSection: (vaultId: number, id: number, sectionId: number, input: SectionUpdate) =>
    http.patch<ReportSection>(`/vaults/${vaultId}/reports/${id}/sections/${sectionId}`, input),
  refreshSection: (vaultId: number, id: number, sectionId: number) => http.post<ReportSection>(`/vaults/${vaultId}/reports/${id}/sections/${sectionId}/refresh`),
  removeSection: (vaultId: number, id: number, sectionId: number) => http.delete(`/vaults/${vaultId}/reports/${id}/sections/${sectionId}`),
  comments: (vaultId: number, id: number) => http.get<ReportComment[]>(`/vaults/${vaultId}/reports/${id}/comments`),
  addComment: (vaultId: number, id: number, body: string, sectionId: number | null) =>
    http.post<ReportComment>(`/vaults/${vaultId}/reports/${id}/comments`, { body, section_id: sectionId }),
  updateComment: (vaultId: number, id: number, commentId: number, input: { body?: string; resolved?: boolean }) =>
    http.patch<ReportComment>(`/vaults/${vaultId}/reports/${id}/comments/${commentId}`, input),
  removeComment: (vaultId: number, id: number, commentId: number) => http.delete(`/vaults/${vaultId}/reports/${id}/comments/${commentId}`),
  validate: (vaultId: number, id: number) => http.get<ReportValidation>(`/vaults/${vaultId}/reports/${id}/validate`),
  render: (vaultId: number, id: number, format: 'markdown' | 'html', view: ReportView) =>
    http.get<ReportRender>(`/vaults/${vaultId}/reports/${id}/render`, { format, view }),
  snapshots: (vaultId: number, id: number) => http.get<SnapshotSummary[]>(`/vaults/${vaultId}/reports/${id}/snapshots`),
  history: (vaultId: number, id: number) => http.get<ReportStatusEvent[]>(`/vaults/${vaultId}/reports/${id}/history`),
  revisions: (vaultId: number, id: number, sectionId: number) => http.get<SectionRevision[]>(`/vaults/${vaultId}/reports/${id}/sections/${sectionId}/revisions`),
  restoreRevision: (vaultId: number, id: number, sectionId: number, revisionId: number) =>
    http.post<ReportSection>(`/vaults/${vaultId}/reports/${id}/sections/${sectionId}/revisions/${revisionId}/restore`),
  createSnapshot: (vaultId: number, id: number, label: string | null) =>
    http.post<Snapshot>(`/vaults/${vaultId}/reports/${id}/snapshots`, label ? { label } : {}),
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
  tasks: (vaultId: number, conversationId?: number) => http.get<Task[]>('/bridge/tasks', { vault_id: vaultId, conversation_id: conversationId, limit: 200 }),
  cancelTask: (id: number) => http.post<Task>(`/bridge/tasks/${id}/cancel`),
  pauseTask: (id: number) => http.post<Task>(`/bridge/tasks/${id}/pause`),
  resumeTask: (id: number) => http.post<Task>(`/bridge/tasks/${id}/resume`),
  approvals: (vaultId: number) => http.get<Approval[]>('/bridge/approvals', { vault_id: vaultId, limit: 200 }),
  decide: (id: number, decision: 'approve' | 'deny', note?: string) => http.post<Approval>(`/bridge/approvals/${id}`, { decision, note }),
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
 * A vault's view of the skill library: its own skills first, then the
 * library's, which can be switched off for this vault alone.
 */
export const vaultSkillsApi = {
  list: (vaultId: number, query: SkillQuery = {}) => http.get<SkillPage>(`/vaults/${vaultId}/skills`, { ...query }),
  categories: (vaultId: number) => http.get<SkillCategory[]>(`/vaults/${vaultId}/skills/categories`),
  get: (vaultId: number, id: string, scope?: SkillScope) =>
    http.get<Skill>(`/vaults/${vaultId}/skills/${id}`, { scope, reader_vault_id: vaultId }),
  create: (vaultId: number, markdown: string) => http.post<Skill>(`/vaults/${vaultId}/skills`, { markdown }),
  save: (vaultId: number, id: string, markdown: string) => http.put<Skill>(`/vaults/${vaultId}/skills/${id}`, { markdown }),
  remove: (vaultId: number, id: string) => http.delete(`/vaults/${vaultId}/skills/${id}`),
  enable: (vaultId: number, id: string, scope?: SkillScope) => http.post<Skill>(`/vaults/${vaultId}/skills/${id}/enable`, {}, { scope }),
  disable: (vaultId: number, id: string, scope?: SkillScope) => http.post<Skill>(`/vaults/${vaultId}/skills/${id}/disable`, {}, { scope }),
  copy: (vaultId: number, id: string, scope?: SkillScope) => http.post<Skill>(`/vaults/${vaultId}/skills/${id}/copy`, { scope }),
  validate: (vaultId: number, markdown: string) => http.post<SkillValidation>(`/vaults/${vaultId}/skills/validate`, { markdown }),
  import: (vaultId: number, markdown: string, replace = false) =>
    http.post<Skill>(`/vaults/${vaultId}/skills/import`, { markdown, replace }),
  versions: (vaultId: number, id: string, scope?: SkillScope) =>
    http.get<SkillVersionSummary[]>(`/vaults/${vaultId}/skills/${id}/versions`, { scope }),
  version: (vaultId: number, id: string, number: number, scope?: SkillScope) =>
    http.get<SkillVersion>(`/vaults/${vaultId}/skills/${id}/versions/${number}`, { scope }),
  diff: (vaultId: number, id: string, from: number, to?: number, scope?: SkillScope) =>
    http.get<SkillDiff>(`/vaults/${vaultId}/skills/${id}/diff`, { from, to, scope }),
  restore: (vaultId: number, id: string, number: number) => http.post<Skill>(`/vaults/${vaultId}/skills/${id}/versions/${number}/restore`),
  suggest: (vaultId: number, context: SkillSuggestContext) =>
    http.post<{ items: SkillSuggestion[] }>(`/vaults/${vaultId}/skills/suggest`, context),
  usage: (vaultId: number, conversationId: number) =>
    http.get<SkillUsage[]>(`/vaults/${vaultId}/skills/usage`, { conversation_id: conversationId }),
}

/**
 * A vault's files: listing and search, create and upload, rename, move,
 * bookmark and tags, text and previews, revisions, archive, trash and
 * storage statistics. Folders are the note folders (`notesApi`).
 */
export const filesApi = {
  list: (vaultId: number, query: FileQuery = {}) => http.get<FilePage>(`/vaults/${vaultId}/files`, { ...query }),
  get: (vaultId: number, id: number) => http.get<VaultFile>(`/vaults/${vaultId}/files/${id}`),
  create: (vaultId: number, input: FileCreate) => http.post<VaultFile>(`/vaults/${vaultId}/files`, input),
  upload: (vaultId: number, file: Blob, name: string, folderId: number | null) =>
    http.upload<VaultFile>(`/vaults/${vaultId}/files/upload`, file, { name, folder_id: folderId }),
  update: (vaultId: number, id: number, input: FileUpdate) => http.patch<VaultFile>(`/vaults/${vaultId}/files/${id}`, input),
  duplicate: (vaultId: number, id: number) => http.post<VaultFile>(`/vaults/${vaultId}/files/${id}/duplicate`, {}),
  redactedCopy: (vaultId: number, id: number) =>
    http.post<{ file: VaultFile; original_id: number; original_sha256: string; changed: boolean }>(`/vaults/${vaultId}/files/${id}/redacted-copy`),
  archive: (vaultId: number, id: number) => http.post<VaultFile>(`/vaults/${vaultId}/files/${id}/archive`),
  unarchive: (vaultId: number, id: number) => http.post<VaultFile>(`/vaults/${vaultId}/files/${id}/unarchive`),
  text: (vaultId: number, id: number) => http.get<FileText>(`/vaults/${vaultId}/files/${id}/text`),
  saveText: (vaultId: number, id: number, text: string, expectedVersion: number) =>
    http.put<VaultFile>(`/vaults/${vaultId}/files/${id}/text`, { text, expected_version: expectedVersion }),
  preview: (vaultId: number, id: number) => http.get<FilePreview>(`/vaults/${vaultId}/files/${id}/preview`),
  verify: (vaultId: number, id: number) => http.get<FileVerify>(`/vaults/${vaultId}/files/${id}/verify`),
  revisions: (vaultId: number, id: number) => http.get<FileRevision[]>(`/vaults/${vaultId}/files/${id}/revisions`),
  restoreRevision: (vaultId: number, id: number, number: number) =>
    http.post<VaultFile>(`/vaults/${vaultId}/files/${id}/revisions/${number}/restore`),
  trash: (vaultId: number, id: number) => http.delete<VaultFile>(`/vaults/${vaultId}/files/${id}`),
  restore: (vaultId: number, id: number) => http.post<VaultFile>(`/vaults/${vaultId}/files/${id}/restore`),
  purge: (vaultId: number, id: number) => http.post<void>(`/vaults/${vaultId}/files/${id}/purge`),
  emptyTrash: (vaultId: number) => http.delete(`/vaults/${vaultId}/files/trash`),
  stats: (vaultId: number) => http.get<FileStats>(`/vaults/${vaultId}/files/stats`),
  starterFolders: (vaultId: number) => http.post(`/vaults/${vaultId}/files/starter-folders`),
}

/**
 * Files attached to findings and reports as evidence: each pins the
 * revision that was evidence and copies nothing.
 */
export const attachmentsApi = {
  list: (vaultId: number, kind: AttachmentKind, objectId: number) =>
    http.get<FileAttachment[]>(`/vaults/${vaultId}/attachments`, { kind, object_id: objectId }),
  create: (vaultId: number, input: AttachmentCreate) => http.post<FileAttachment>(`/vaults/${vaultId}/attachments`, input),
  update: (vaultId: number, id: number, input: AttachmentUpdate) => http.patch<FileAttachment>(`/vaults/${vaultId}/attachments/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/attachments/${id}`),
  ofFile: (vaultId: number, fileId: number) => http.get<FileAttachment[]>(`/vaults/${vaultId}/files/${fileId}/attachments`),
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
  lookup: (vaultId: number, input: { provider: string; domain: string }) => http.post<ProviderLookupResult>(`/vaults/${vaultId}/assets/providers/lookup`, input),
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
  render: (vaultId: number, flowId: number, part: 'request' | 'response', plugin: string, renderer: string, reveal?: boolean) =>
    http.get<PluginRender>(`/vaults/${vaultId}/flows/${flowId}/body/${part}/render`, { plugin, renderer, ...(typeof reveal === 'boolean' ? { reveal } : {}) }),
}

export const workflowsApi = {
  nodes: () => http.get<{ nodes: NodeSpec[]; events: string[] }>('/workflows/nodes'),
  templates: () => http.get<WorkflowTemplate[]>('/workflows/templates'),
  check: (input: WorkflowWrite) => http.post<{ problems: WorkflowProblem[] }>('/workflows/check', input),
  list: (vaultId: number) => http.get<Workflow[]>(`/vaults/${vaultId}/workflows`),
  create: (vaultId: number, input: WorkflowWrite) => http.post<Workflow>(`/vaults/${vaultId}/workflows`, input),
  fromTemplate: (vaultId: number, key: string) => http.post<Workflow>(`/vaults/${vaultId}/workflows/from-template/${encodeURIComponent(key)}`, {}),
  update: (vaultId: number, id: number, input: Partial<WorkflowWrite>) => http.patch<Workflow>(`/vaults/${vaultId}/workflows/${id}`, input),
  remove: (vaultId: number, id: number) => http.delete(`/vaults/${vaultId}/workflows/${id}`),
  versions: (vaultId: number, id: number) => http.get<WorkflowVersion[]>(`/vaults/${vaultId}/workflows/${id}/versions`),
  restore: (vaultId: number, id: number, version: number) => http.post<Workflow>(`/vaults/${vaultId}/workflows/${id}/versions/${version}/restore`, {}),
  runs: (vaultId: number, id: number) => http.get<WorkflowRun[]>(`/vaults/${vaultId}/workflows/${id}/runs`),
  start: (vaultId: number, id: number, dryRun: boolean) => http.post<WorkflowRun>(`/vaults/${vaultId}/workflows/${id}/runs`, { dry_run: dryRun }),
  run: (vaultId: number, runId: number) => http.get<WorkflowRun>(`/vaults/${vaultId}/workflow-runs/${runId}`),
  approve: (vaultId: number, runId: number) => http.post<WorkflowRun>(`/vaults/${vaultId}/workflow-runs/${runId}/approve`, {}),
  cancel: (vaultId: number, runId: number) => http.post<WorkflowRun>(`/vaults/${vaultId}/workflow-runs/${runId}/cancel`, {}),
  resume: (vaultId: number, runId: number) => http.post<WorkflowRun>(`/vaults/${vaultId}/workflow-runs/${runId}/resume`, {}),
}

export const referencesApi = {
  resolve: (vaultId: number, texts: string[]) => http.post<{ results: NoteLink[][] }>(`/vaults/${vaultId}/references/resolve`, { texts }),
}

export const webhooksApi = {
  events: () => http.get<WebhookEvent[]>('/webhooks/events'),
  list: () => http.get<Webhook[]>('/webhooks'),
  create: (input: WebhookInput) => http.post<WebhookSecret>('/webhooks', input),
  update: (id: number, input: Partial<WebhookInput> & { enabled?: boolean; all_vaults?: boolean }) => http.patch<Webhook>(`/webhooks/${id}`, input),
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
  tickets: (vaultId: number, findingId: number) => http.get<FindingTicket[]>(`/vaults/${vaultId}/findings/${findingId}/tickets`),
  draft: (vaultId: number, findingId: number, trackerId: number) => http.get<TicketDraft>(`/vaults/${vaultId}/findings/${findingId}/tickets/draft`, { tracker_id: trackerId }),
  createTicket: (vaultId: number, findingId: number, draft: TicketDraft) => http.post<FindingTicket>(`/vaults/${vaultId}/findings/${findingId}/tickets`, draft),
  sync: (vaultId: number, findingId: number, ticketId: number) => http.post<FindingTicket>(`/vaults/${vaultId}/findings/${findingId}/tickets/${ticketId}/sync`),
}
