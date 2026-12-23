/**
 * Report Studio as the backend returns it (`docs/guides/reports.md`).
 */

import type { NoteLink } from './notesTypes'

export type ReportTemplateName = 'bug_bounty' | 'pentest' | 'executive' | 'custom'

export type ReportStatus = 'draft' | 'in_review' | 'final'

export type ReportView = 'technical' | 'executive'

export type ReportFormat = 'markdown' | 'html' | 'docx'

export type SectionKind =
  | 'summary'
  | 'scope'
  | 'methodology'
  | 'findings'
  | 'finding'
  | 'evidence'
  | 'impact'
  | 'limitations'
  | 'remediation'
  | 'appendix'
  | 'retest'
  | 'custom'

export type MetaField = 'client' | 'program' | 'tester' | 'start_date' | 'end_date' | 'version'

export interface Branding {
  org_name:     string | null
  accent_color: string | null
  footer:       string | null
}

export type ReportMeta = Record<MetaField, string | null>

export interface ReportSummary {
  id:             number
  vault_id:       number
  title:          string
  template:       ReportTemplateName
  status:         ReportStatus
  audience:       ReportView
  actor:          string
  locked:         boolean
  branding:       Branding
  meta:           ReportMeta
  section_count:  number
  finding_count:  number
  open_comments:  number
  snapshot_count: number
  created_at:     string | null
  updated_at:     string | null
  finalized_at:   string | null
}

export interface FindingLive {
  id:         number
  exists:     boolean
  title:      string
  severity:   string
  status:     string
  cvss_score: string | null
}

export interface ReportSection {
  id:                number
  report_id:         number
  kind:              SectionKind
  position:          number
  title:             string
  body:              string
  included:          boolean
  hint?:             string
  finding_id:        number | null
  note_id:           number | null
  evidence_flow_ids: number[]
  actor:             string
  finding:           FindingLive | null
  links:             NoteLink[]
  open_comments:     number
  created_at:        string | null
  updated_at:        string | null
}

export interface Report extends ReportSummary {
  sections: ReportSection[]
}

export interface SectionSpec {
  kind:     SectionKind
  title:    string
  required: boolean
  included: boolean
  body:     string
  hint:     string
}

export interface ReportTemplate {
  name:          ReportTemplateName
  title:         string
  description:   string
  audience:      ReportView
  required_meta: MetaField[]
  finding_hint:  string
  sections:      SectionSpec[]
}

export interface EvidenceChoice {
  finding_id: number
  flow_ids:   number[]
}

export interface ReportCreate {
  title?:         string
  template:       ReportTemplateName
  audience?:      ReportView
  finding_ids:    number[]
  note_ids:       number[]
  evidence?:      EvidenceChoice[]
  auto_evidence:  boolean
  branding?:      Partial<Branding>
  meta?:          Partial<ReportMeta>
}

export interface ReportUpdate {
  title?:    string
  audience?: ReportView
  branding?: Partial<Branding>
  meta?:     Partial<ReportMeta>
}

export interface SectionCreate {
  kind:               SectionKind
  title?:             string
  body?:              string
  included?:          boolean
  finding_id?:        number
  note_id?:           number
  evidence_flow_ids?: number[]
  position?:          number
}

export interface SectionUpdate {
  title?:             string
  body?:              string
  included?:          boolean
  note_id?:           number | null
  evidence_flow_ids?: number[]
  base_updated_at?:   string | null
  resolve_conflict?:  boolean
}

export interface ReportComment {
  id:          number
  report_id:   number
  section_id:  number | null
  author:      string
  body:        string
  resolved:    boolean
  resolved_at: string | null
  created_at:  string | null
  updated_at:  string | null
}

export interface ReportIssue {
  level:      'error' | 'warning'
  code:       string
  message:    string
  section_id: number | null
  details:    Record<string, unknown>
}

export interface ReportValidation {
  ok:       boolean
  errors:   ReportIssue[]
  warnings: ReportIssue[]
}

export interface ReportRender {
  format:   ReportFormat
  view:     ReportView
  content:  string
  checksum: string
  size:     number
}

export interface SnapshotSummary {
  id:          number
  report_id:   number
  number:      number
  reason:      'manual' | 'final'
  label:       string | null
  status:      ReportStatus
  title:       string
  checksum:    string
  size:        number
  finding_ids: number[]
  actor:       string
  created_at:  string | null
}

export interface Snapshot extends SnapshotSummary {
  markdown: string
}

export interface ReportStatusEvent {
  id:          number
  report_id:   number
  from_status: string
  to_status:   string
  actor:       string
  forced:      boolean
  note:        string | null
  created_at:  string | null
}

export interface SectionRevision {
  id:         number
  report_id:  number
  section_id: number
  title:      string
  body:       string
  actor:      string
  written_at: string | null
  created_at: string | null
}
