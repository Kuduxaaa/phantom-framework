
export interface DraftCheck {
  id:       string
  ok:       boolean
  blocking: boolean
  message:  string
}

export interface ReportDraft {
  id:                 number
  finding_id:         number
  program_id:         number | null
  program_name:       string | null
  provider:           string | null
  title:              string
  asset:              string | null
  weakness:           string | null
  severity:           string | null
  summary:            string | null
  steps:              string | null
  impact:             string | null
  status:             'draft' | 'handed_off'
  handed_off_at:      string | null
  checks:             DraftCheck[]
  ready:              boolean
  markdown:           string
  submit_url:         string | null
  external_report_id: number | null
  updated_at:         string | null
}

export type ReportDraftInput = Partial<Pick<ReportDraft, 'title' | 'asset' | 'weakness' | 'severity' | 'summary' | 'steps' | 'impact'>>
