/**
 * Model provider API types (`backend/app/schemas/providers.py`). A
 * credential is sent once with `SecretSet` and never comes back: reads
 * carry `has_secret` and its last four characters at most.
 */

import type { Grants } from './connectionsTypes'

export type ProviderKind = 'openai' | 'anthropic' | 'deepseek' | 'gemini' | 'openai_compatible' | 'ollama' | 'lmstudio'

export type ProviderMode = 'remote' | 'local'

export interface ProviderPreset {
  kind:         ProviderKind
  label:        string
  adapter:      'openai_compat' | 'anthropic' | 'gemini'
  base_url:     string
  mode:         ProviderMode
  needs_secret: boolean
  hint:         string
}

export interface GrantPreset {
  key:         string
  label:       string
  description: string
  grants:      Grants
}

export interface ProviderCatalog {
  presets:       ProviderPreset[]
  grant_presets: GrantPreset[]
}

export interface LastTest {
  at:      string | null
  ok:      boolean | null
  code:    string | null
  message: string | null
}

export interface Provider {
  id:                         number
  agent_id:                   string | null
  kind:                       ProviderKind
  display_name:               string
  base_url:                   string
  mode:                       ProviderMode
  local_host:                 string | null
  local_port:                 number | null
  model:                      string | null
  context_limit:              number | null
  max_output_tokens:          number
  timeout_seconds:            number
  price_input_per_mtok:       number | null
  price_output_per_mtok:      number | null
  budget_conversation_tokens: number | null
  budget_daily_tokens:        number | null
  enabled:                    boolean
  has_secret:                 boolean
  secret_last4:               string | null
  capabilities:               Record<string, boolean>
  grants:                     Grants
  preset:                     string | null
  auto_approve:               string[]
  last_test:                  LastTest
  created_at:                 string | null
  updated_at:                 string | null
}

export interface ProviderSettings {
  display_name?:               string
  base_url?:                   string
  mode?:                       ProviderMode
  local_confirmed?:            boolean
  model?:                      string | null
  context_limit?:              number | null
  max_output_tokens?:          number
  timeout_seconds?:            number
  price_input_per_mtok?:       number | null
  price_output_per_mtok?:      number | null
  budget_conversation_tokens?: number | null
  budget_daily_tokens?:        number | null
  enabled?:                    boolean
}

export interface ProviderCreate extends ProviderSettings {
  kind:         ProviderKind
  display_name: string
  base_url:     string
  secret?:      string
}

/**
 * Models of a provider not saved yet (or being edited), before saving.
 */
export interface DraftDiscover {
  kind:            ProviderKind
  base_url:        string
  mode:            'remote' | 'local'
  local_confirmed: boolean
  secret?:         string
  provider_id?:    number
}

export interface ProviderGrantsUpdate {
  preset?:       string
  grants?:       Grants
  auto_approve?: string[]
}

export interface ModelInfo {
  id:            string
  label:         string
  context_limit: number | null
}

export interface TestResult {
  ok:          boolean
  code:        string | null
  message:     string | null
  model_count: number
  latency_ms:  number
  models:      ModelInfo[]
}

export interface UsageTotals {
  calls:          number
  input_tokens:   number
  output_tokens:  number
  estimated_cost: number | null
  unpriced_calls: number
}

export interface UsageRow extends UsageTotals {
  key:   string
  label: string
}

export interface UsageSummary {
  days:            number
  totals:          UsageTotals
  by_provider:     UsageRow[]
  by_day:          UsageRow[]
  by_conversation: UsageRow[]
}

export interface PreviewRequest {
  conversation_id?: number | null
  refs:             { kind: string; id: number | string }[]
  share_context:    boolean
}

export interface PreviewRef {
  kind:      string
  id:        string
  sensitive: boolean
  visible:   boolean
}

export interface SharingPreview {
  provider_id:    number
  display_name:   string
  destination:    string
  mode:           ProviderMode
  model:          string | null
  context:        Record<string, unknown> | null
  context_shared: boolean
  redacted:       boolean
  refs:           PreviewRef[]
  sensitive:      number
  tools_offered:  number
  tools_ask:      number
  notice:         string
}
