/**
 * A workspace's executive summary (`docs/guides/executive-summary.md`).
 */

export interface ExecutiveWeek {
  week:     string
  opened:   number
  resolved: number
}

export interface ExecutiveSummary {
  workspace:        string
  generated_at: string
  risk:         { open: Record<string, number>; score: number; overdue: number; accepted: number }
  trend:        ExecutiveWeek[]
  remediation:  { resolved: number; open: number; percent: number | null; median_days: number | null }
  coverage:     { targets: number; tested_recent: number; never_tested: number; scans_recent: number; assets: number }
  scope:        { included: number; excluded: number }
}
