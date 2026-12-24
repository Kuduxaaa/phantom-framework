/**
 * Shapes of the skill registry API (`docs/design/skills-engine.md`).
 *
 * A summary carries a skill's metadata as the library lists it; a full
 * skill adds its content, references, scanner flags and the checks the
 * engine ran against the registry and the reader's grants.
 */

export type SkillScope = 'builtin' | 'global'

export interface SkillObjectRule {
  kind:   string
  status: string[]
}

export interface SkillAppliesTo {
  modules?:      string[]
  objects?:      SkillObjectRule[]
  technologies?: string[]
}

export interface SkillSummary {
  id:              string
  scope:           SkillScope
  name:            string
  summary:         string
  category:        string
  version:         string
  number:          number
  enabled:         boolean
  read_only:       boolean
  origin:          string
  author:          string
  license:         string
  applies_to:      SkillAppliesTo
  requires_grants: string[]
  checklist_count: number
  sections:        string[]
  flag_count:      number
  shadows:         SkillScope[]
  updated_at:      string | null
}

export interface SkillIssue {
  code:    string
  message: string
  field:   string | null
}

export interface SkillFlag {
  rule:     string
  category: string
  severity: string
  location: string
  line:     number
  excerpt:  string
}

export interface SkillDependencyCheck {
  id:      string
  range:   string
  status:  'ok' | 'missing' | 'conflict' | 'disabled'
  version: string | null
  scope:   string | null
}

export interface SkillCapabilityCheck {
  id:      string
  known:   boolean
  label:   string | null
  grant:   string | null
  agents:  boolean
  granted: boolean | null
}

export interface SkillChecks {
  ok:             boolean
  dependencies:   SkillDependencyCheck[]
  capabilities:   SkillCapabilityCheck[]
  grants:         { grant: string; granted: boolean }[]
  missing_grants: string[]
}

export interface SkillReference {
  kind:    string
  id:      string
  label:   string | null
  exists:  boolean | null
  visible: boolean
}

export interface SkillSection {
  name:   string
  body:   string
  tokens: number
}

export interface SkillCheck {
  id:    string
  check: string
}

export interface SkillProvenance {
  author:       string
  origin:       string
  license:      string
  attribution?: string | null
  source?:      string | null
  changes?:     string | null
}

export interface SkillConfigField {
  type:         string
  values?:      string[]
  default?:     unknown
  description?: string
}

export interface Skill extends SkillSummary {
  requires_context: { kind: string; status?: string[] }[]
  compatible_with:  string[]
  depends_on:       { id: string; version?: string }[]
  config:           Record<string, SkillConfigField>
  provenance:       SkillProvenance
  checklist:        SkillCheck[]
  instructions:     string
  section_bodies:   SkillSection[]
  references:       SkillReference[]
  flags:            SkillFlag[]
  checks:           SkillChecks
  checksum:         string
  version_count:    number
  warnings:         SkillIssue[]
}

export interface SkillPage {
  items: SkillSummary[]
  total: number
}

export interface SkillCategory {
  id:    string
  label: string
  count: number
}

export interface SkillValidation {
  valid:    boolean
  errors:   SkillIssue[]
  warnings: SkillIssue[]
  flags:    SkillFlag[]
  checks:   SkillChecks | null
  document: Record<string, unknown> | null
}

export interface SkillVersionSummary {
  number:        number
  version:       string
  name:          string
  checksum:      string
  author:        string
  actor:         string
  restored_from: number | null
  flag_count:    number
  current:       boolean
  created_at:    string | null
}

export interface SkillVersion extends SkillVersionSummary {
  document: Record<string, unknown>
  markdown: string
}

export interface SkillDiff {
  from_number:  number
  to_number:    number
  from_version: string
  to_version:   string
  changed:      string[]
  diff:         string
}

export interface SkillSuggestion {
  id:              string
  scope:           SkillScope
  name:            string
  summary:         string
  category:        string
  version:         string
  score:           number
  reasons:         string[]
  preselect:       boolean
  missing_context: string[]
}

export interface SkillSuggestContext {
  module?:  string
  objects?: { kind: string; id?: number; status?: string }[]
  topic?:   string
  limit?:   number
}

export interface SkillUsage {
  conversation_id: number
  id:              string
  scope:           SkillScope
  number:          number
  version:         string
  part:            string
  tokens:          number
  actor:           string
  created_at:      string | null
}

export interface SkillQuery {
  q?:        string
  category?: string
  scope?:    SkillScope
  enabled?:  boolean
}
