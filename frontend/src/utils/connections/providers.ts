/**
 * Pure helpers of the AI providers settings: form defaults from a
 * preset, the host and port a local provider authorises, the status line
 * of the last test, token and cost formatting (actual usage and
 * estimates never mixed), and the grants that can be allowed without
 * asking.
 */

import type { Grants } from '@/api/connectionsTypes'
import type { LastTest, Provider, ProviderPreset } from '@/api/providerTypes'
import { t } from '@/i18n'
import { formatFixed } from '@/i18n/format'

export interface Endpoint {
  scheme: string
  host:   string
  port:   number
}

export interface ProviderDraft {
  kind:               ProviderPreset['kind']
  displayName:        string
  baseUrl:            string
  mode:               'remote' | 'local'
  model:              string
  secret:             string
  contextLimit:       string
  maxOutput:          string
  timeout:            string
  priceIn:            string
  priceOut:           string
  budgetConversation: string
  budgetDaily:        string
}

const DEFAULT_PORTS: Record<string, number> = { 'http:': 80, 'https:': 443 }

const TEST_CODES = ['auth', 'rate_limit', 'unavailable', 'invalid_model', 'context_exceeded', 'interrupted', 'bad_request', 'egress_refused'] as const

type TestCode = (typeof TEST_CODES)[number]

const PRESET_KINDS = ['openai', 'anthropic', 'deepseek', 'gemini', 'openai_compatible', 'ollama', 'lmstudio'] as const

type PresetKind = (typeof PRESET_KINDS)[number]

/**
 * The words for a failure code, or null when the code is not known.
 */
function testText(code: string | null | undefined): string | null {
  return (TEST_CODES as readonly string[]).includes(code ?? '') ? t(`connections.providers.test.${code as TestCode}`) : null
}

/**
 * The one-line hint of a provider preset in the active language; the
 * backend's text for a kind this interface does not know.
 */
export function providerHint(preset: ProviderPreset | null | undefined): string {
  if (!preset) {
    return ''
  }

  return (PRESET_KINDS as readonly string[]).includes(preset.kind) ? t(`connections.providers.presets.hints.${preset.kind as PresetKind}`) : preset.hint
}

/**
 * The host and port of a URL, or null when it is not a full http(s) URL.
 */
export function endpointOf(url: string): Endpoint | null {
  try {
    const parsed = new URL(url.trim())

    if (!(parsed.protocol in DEFAULT_PORTS) || !parsed.hostname) {
      return null
    }

    return {
      scheme: parsed.protocol.replace(':', ''),
      host:   parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase(),
      port:   parsed.port ? Number(parsed.port) : DEFAULT_PORTS[parsed.protocol]!,
    }
  } catch {
    return null
  }
}

const PRIVATE_HOST = /^(localhost|.*\.localhost|host\.docker\.internal|127\..*|10\..*|192\.168\..*|172\.(1[6-9]|2\d|3[01])\..*|169\.254\..*|::1|f[cd][0-9a-f]{2}:.*)$/i

/**
 * Where an address is: `local` for this machine, private networks and
 * bare machine names, else `remote`; null while it is not a full URL.
 */
export function modeOf(url: string): ProviderDraft['mode'] | null {
  const endpoint = endpointOf(url)

  if (!endpoint) {
    return null
  }

  return PRIVATE_HOST.test(endpoint.host) || !/[.:]/.test(endpoint.host) ? 'local' : 'remote'
}

/**
 * Whether a key must be typed: the provider asks for one and the address
 * is still its own. A gateway or a local server at another address may
 * need none.
 */
export function secretRequired(preset: ProviderPreset | null | undefined, baseUrl: string): boolean {
  return Boolean(preset?.needs_secret) && endpointOf(baseUrl)?.host === endpointOf(preset!.base_url)?.host
}

/**
 * A new provider's fields from its preset.
 */
export function draftFrom(preset: ProviderPreset): ProviderDraft {
  return {
    kind:               preset.kind,
    displayName:        preset.label,
    baseUrl:            preset.base_url,
    mode:               preset.mode,
    model:              '',
    secret:             '',
    contextLimit:       '',
    maxOutput:          '2048',
    timeout:            '60',
    priceIn:            '',
    priceOut:           '',
    budgetConversation: '',
    budgetDaily:        '',
  }
}

/**
 * The fields of an existing provider (never its credential).
 */
export function draftOf(provider: Provider): ProviderDraft {
  const text = (value: number | null) => (value === null || value === undefined ? '' : String(value))

  return {
    kind:               provider.kind,
    displayName:        provider.display_name,
    baseUrl:            provider.base_url,
    mode:               provider.mode,
    model:              provider.model ?? '',
    secret:             '',
    contextLimit:       text(provider.context_limit),
    maxOutput:          String(provider.max_output_tokens),
    timeout:            String(provider.timeout_seconds),
    priceIn:            text(provider.price_input_per_mtok),
    priceOut:           text(provider.price_output_per_mtok),
    budgetConversation: text(provider.budget_conversation_tokens),
    budgetDaily:        text(provider.budget_daily_tokens),
  }
}

/**
 * A number field as a value: blank is null, anything else must parse.
 */
export function numberOrNull(value: string): number | null {
  const trimmed = value.trim()

  return trimmed === '' || Number.isNaN(Number(trimmed)) ? null : Number(trimmed)
}

/**
 * What is wrong with a draft, if anything.
 */
export function draftProblem(draft: ProviderDraft, confirmed: boolean, needsSecret: boolean, editing: boolean): string | null {
  const endpoint = endpointOf(draft.baseUrl)

  if (!draft.displayName.trim()) {
    return t('connections.providers.problems.name')
  }

  if (!endpoint) {
    return t('connections.providers.problems.baseUrl')
  }

  if (draft.mode === 'remote' && endpoint.scheme !== 'https') {
    return t('connections.providers.problems.https')
  }

  if (draft.mode === 'local' && !confirmed) {
    return t('connections.providers.problems.confirm', { host: endpoint.host, port: endpoint.port })
  }

  if (needsSecret && !editing && !draft.secret.trim()) {
    return t('connections.providers.problems.key')
  }

  return null
}

/**
 * The status of the last connection test, in words, with a tone.
 */
export function testLine(test: LastTest): { text: string; tone: 'ok' | 'fail' | 'idle' } {
  if (test.ok === null || test.ok === undefined) {
    return { text: t('connections.providers.test.notTested'), tone: 'idle' }
  }

  if (test.ok) {
    return { text: t('connections.providers.test.connected'), tone: 'ok' }
  }

  return { text: testText(test.code) ?? t('connections.providers.test.failed'), tone: 'fail' }
}

/**
 * A friendly reason for a failure code.
 */
export function failureText(code: string | null): string {
  return testText(code) ?? t('connections.providers.test.failed')
}

/**
 * Tokens, compact (`12.4k`).
 */
export function formatTokens(value: number): string {
  if (value >= 1_000_000) {
    return t('connections.providers.format.millions', { n: formatFixed(value / 1_000_000) })
  }

  return value >= 10_000 ? t('connections.providers.format.thousands', { n: formatFixed(value / 1000) }) : String(value)
}

/**
 * An estimated cost, marked as one; a dash without pricing.
 */
export function formatEstimate(value: number | null): string {
  if (value === null || value === undefined) {
    return '—'
  }

  return t('connections.providers.format.estimate', { n: formatFixed(value, value < 0.01 ? 4 : 2) })
}

/**
 * The granted actions that can be allowed without asking: never reads,
 * never the Bridge plumbing Phantom runs for the provider itself.
 */
export function askingGrants(grants: Grants): string[] {
  return Object.entries(grants)
    .filter(([resource]) => resource !== 'bridge')
    .flatMap(([resource, actions]) => actions.filter((action) => action !== 'read').map((action) => `${resource}.${action}`))
    .sort()
}

/**
 * How many "allowed without asking" entries a provider actually shows as
 * switches: only those that are askable (`askingGrants`), so a stored list
 * that also carries inert entries — Bridge plumbing, say — never counts
 * above the total offered.
 */
export function autoApproveShown(autoApprove: string[], grants: Grants): number {
  const askable = new Set(askingGrants(grants))

  return autoApprove.filter((key) => askable.has(key)).length
}
