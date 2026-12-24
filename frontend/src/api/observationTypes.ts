/**
 * What recorded traffic shows (`docs/guides/observations.md`).
 */

import type { Severity } from '@/types'

export interface Observation {
  kind:       string
  host:       string
  title:      string
  severity:   Lowercase<Severity>
  cwe:        string
  text:       string
  fix:        string
  count:      number
  examples:   { flow_id: number; path: string; evidence: string }[]
  finding_id: number | null
}

export interface Observations {
  read:   number
  items:  Observation[]
  tokens: number[]
}

export interface TokenChecks {
  tried:  number
  tokens: { algorithm: string; claims: string[]; expires_at: string | null; weak_secret: string | null; problems: string[] }[]
}
