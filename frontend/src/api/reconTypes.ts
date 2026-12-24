/**
 * Recon shapes, as returned by `/vaults/{id}/recon`
 * (`docs/guides/recon.md`): one host looked at step by step, what each
 * step learned, and the conclusions made of it.
 */

export type ReconStatus = 'running' | 'completed' | 'cancelled' | 'stopped' | 'failed'

export type ReconStepName = 'dns' | 'registration' | 'subdomains' | 'archive' | 'ports' | 'web' | 'tls' | 'names'

export interface ReconStep {
  name:   ReconStepName
  active: boolean
  state:  'waiting' | 'running' | 'done' | 'skipped' | 'failed' | 'stopped'
  note:   string | null
}

export interface ReconCheck {
  id:         string
  title:      string
  state:      'ok' | 'info' | 'warn' | 'bad' | 'unknown'
  text:       string
  severity:   'critical' | 'high' | 'medium' | 'low' | 'info'
  cwe:        string | null
  fix:        string | null
  url:        string | null
  suspected:  boolean
  finding_id: number | null
}

export interface ReconName {
  name:      string
  addresses: string[]
  cname:     string | null
  in_scope:  boolean
  url:       string | null
  status:    number | null
  title:     string | null
  source:    string
}

export interface ReconPage {
  url:          string
  status:       number
  title:        string | null
  location:     string | null
  flow_id:      number
  technologies: { name: string; version: string | null }[]
}

export interface ReconTls {
  host:            string
  port:            number
  subject:         string
  issuer:          string
  not_before:      string
  not_after:       string
  names:           string[]
  self_signed:     boolean
  key:             string
  trusted:         boolean
  why:             string | null
  versions:        Record<string, boolean | null>
  forward_secrecy: boolean | null
}

export interface ReconArchived {
  url:     string
  seen:    string | null
  notable: boolean
  params:  boolean
}

export interface ReconResult {
  dns?:          { records: Record<string, string[]> }
  registration?: { domain: string; registrar: string | null; statuses: string[]; nameservers: string[]; registered: string | null; expires: string | null; changed: string | null }
  subdomains?:   { names: ReconName[]; total: number; notes: string[] }
  archive?:      { urls: ReconArchived[]; total: number; capped: boolean }
  ports?:        { address: string; checked: number; open: { port: number; service: string; product: string | null }[] }
  web?:          { pages: ReconPage[] }
  tls?:          { services: ReconTls[] }
  names?:        { asked: number }
}

export interface ReconSummary {
  id:          number
  host:        string
  port:        number | null
  active:      boolean
  status:      ReconStatus
  actor:       string
  steps:       ReconStep[]
  issues:      number
  title:       string | null
  subdomains:  number
  error:       string | null
  created_at:  string
  finished_at: string | null
}

export interface ReconRun extends ReconSummary {
  result: ReconResult
  checks: ReconCheck[]
}

export interface ReconFinding {
  finding_id: number
  title:      string
}
