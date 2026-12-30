/**
 * Phantom Framework — Domain types.
 *
 * Mirrors the backend SQL models so the frontend speaks the same language as the API.
 */

import type { FlowKind, WsSessionSummary } from '@/api/websocketTypes'
import type { FindingStandard } from '@/api/types'

export type PlatformType = 'HACKERONE' | 'BUGCROWD' | 'INTIGRITI' | 'YESWEHACK' | 'CUSTOM'

export type TargetType = 'WEB' | 'API' | 'MOBILE' | 'NETWORK' | 'CLOUD' | 'OTHER'

export type TargetStatus = 'ACTIVE' | 'ARCHIVED' | 'BLACKLISTED' | 'VULNERABLE'

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'

export type FindingStatus =
  | 'SUSPECTED'
  | 'NEW'
  | 'TRIAGING'
  | 'VALIDATED'
  | 'REPORTED'
  | 'ACCEPTED'
  | 'RESOLVED'
  | 'DUPLICATE'
  | 'FALSE_POSITIVE'
  | 'WONT_FIX'
  | 'REOPENED'

export type ScanType =
  | 'SUBDOMAIN_ENUM'
  | 'JAVASCRIPT_ANALYSIS'
  | 'SERVICE_DETECTION'
  | 'DNS_RESOLUTION'
  | 'PORT_SCAN'
  | 'WEB_CRAWL'
  | 'TECHNOLOGY_DETECTION'
  | 'SSL_ANALYSIS'
  | 'VULNERABILITY_SCAN'
  | 'CUSTOM_SIGNATURE'
  | 'FULL_RECON'

export type ScanStatus = 'QUEUED' | 'RUNNING' | 'PAUSED' | 'COMPLETED' | 'CANCELLED' | 'FAILED'

export type AssetStatus = 'NEW' | 'VERIFIED' | 'CHANGED' | 'REMOVED' | 'MONITORED'

export type ScanLineLevel = 'info' | 'critical' | 'high' | 'medium' | 'low' | 'warn' | 'error' | 'finding'

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'OPTIONS' | 'HEAD'

export interface ScopeRules {
  in: string[]
  out: string[]
  in_urls?: string[]
  out_urls?: string[]
}

export interface WorkspaceStats {
  targets: number
  findings: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  scans_running: number
}

export interface Workspace {
  name: string
  platform: PlatformType
  target_domain: string
  program_url?: string
  scope_rules: ScopeRules
  scope_enabled: boolean
  stats: WorkspaceStats
  created_at: Date | null
  last_activity: Date | null
}

export interface Target {
  id: number
  identifier: string
  target_type: TargetType
  status: TargetStatus
  is_wildcard: boolean
  ip_address: string | null
  tech_stack: string[]
  risk_score: number
  description: string | null
  last_scanned_at: Date | null
  created_at: Date | null
  assets_count: number
  findings_count: number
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

export interface Finding {
  id: number
  target_id: number
  target_identifier: string | null
  scan_id: number | null
  signature_pk: number | null
  signature_id: string | null
  title: string
  severity: Severity
  status: FindingStatus
  cvss_score: string | null
  cvss_vector: string | null
  cvss_version: '3.1' | '4.0' | null
  cvss_source: 'computed' | 'provided' | null
  severity_rationale: string | null
  assignee: string | null
  is_duplicate: boolean
  source: 'scan' | 'manual' | 'agent' | 'import'
  confidence: 'tentative' | 'firm' | 'certain'
  app_version: string | null
  external_report_id: number | null
  scope_version: number | null
  scope_rules: { in: string[]; out: string[]; enabled?: boolean } | null
  scope_in: boolean | null
  duplicate_of_id: number | null
  cve_id?: string | null
  cwe_id?: string | null
  standards?: FindingStandard[]
  remediation_due?: string | null
  risk_accepted_reason?: string | null
  risk_accepted_by?: string | null
  risk_accepted_until?: string | null
  risk_accepted?: boolean
  overdue?: boolean
  affected_url: string
  affected_parameter: string | null
  description: string
  poc: string
  remediation: string
  evidence: { matches?: EvidenceMatch[]; total_matches?: number; signature_id?: string; limitations?: string; headers?: Record<string, unknown> } | null
  created_at: Date
  updated_at: Date | null
  reported_at?: Date | null
  bounty_amount?: number
}

export interface ScanLine {
  ts: string
  level: ScanLineLevel
  text: string
}

export interface ScanRecord {
  id: number
  target_id: number
  target_identifier: string
  status: ScanStatus
  url: string
  engines: string[]
  config: Record<string, any>
  summary: Record<string, any>
  error_message: string | null
  findings_count: number
  environment_id: number | null
  started_at: Date | null
  completed_at: Date | null
  duration_seconds: number | null
  created_at: Date
}

export interface ProxyEntry {
  id: number
  ts: number
  method: HttpMethod
  scheme: string
  host: string
  port: number
  path: string
  status: number
  size: number
  dur: number
  mime: string
  is_https: boolean
  in_scope: boolean
  error: string | null
  source: 'proxy' | 'replay' | 'import' | 'intruder' | 'scan'
  import_batch: string | null
  label: string | null
  intercepted: boolean
  edited: boolean
  bookmarked: boolean
  tag_ids: number[]
  kind: FlowKind
  ws: WsSessionSummary | null
}

export interface SignatureTemplate {
  id: string
  pk: number
  signature_id: string
  name: string
  severity: Lowercase<Severity>
  category: string
  tags: string[]
  is_active: boolean
  execution_count: number
  success_count: number
  version: string
  author: string
  description: string
  source: 'builtin' | 'user'
}

export type ViewKey =
  | 'workspace'
  | 'targets'
  | 'findings'
  | 'assets'
  | 'recon'
  | 'browser'
  | 'programs'
  | 'scans'
  | 'autopilot'
  | 'plans'
  | 'signatures'
  | 'skills'
  | 'files'
  | 'payloads'
  | 'proxy'
  | 'workflows'
  | 'notes'
  | 'reports'
  | 'agent'
  | 'settings'
