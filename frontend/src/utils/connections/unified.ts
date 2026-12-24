/**
 * One list for everything AI in Settings → AI & Agents: each model
 * provider Phantom talks to (Standard AI) and each Bridge token an
 * external agent connects with (Bridge), with a status taken from real
 * activity or the last test, the client or model, the permission preset
 * (short, for the row) and the full access summary (for its tooltip and
 * the Access list), and the last activity. Pure: built from what the
 * stores hold.
 */

import type { AgentRead, Grants, Preset, TokenRead } from '@/api/connectionsTypes'
import type { Provider } from '@/api/providerTypes'
import { t, tn } from '@/i18n'
import { matchPreset, normalize, presetLabel, summarize } from './grants'
import { testLine } from './providers'

export type ConnectionKind = 'standard' | 'bridge'

export type ConnectionTone = 'ok' | 'warn' | 'fail' | 'idle' | 'off'

export interface ConnectionRow {
  key:          string
  kind:         ConnectionKind
  name:         string
  client:       string
  detail:       string
  status:       { text: string; tone: ConnectionTone }
  preset:       string
  access:       string
  lastActivity: string | null
  provider:     Provider | null
  token:        TokenRead | null
  agents:       AgentRead[]
}

/**
 * The name of each connection kind, translated whenever read.
 */
export const KIND_LABELS: Record<ConnectionKind, string> = {
  get standard(): string {
    return t('connections.overview.kinds.standard')
  },

  get bridge(): string {
    return t('connections.overview.kinds.bridge')
  },
}

const ONLINE = new Set(['connected', 'connecting'])

/**
 * The later of two times, either possibly missing.
 */
function latest(...values: (string | null | undefined)[]): string | null {
  return values.filter((value): value is string => Boolean(value)).sort().at(-1) ?? null
}

/**
 * The preset name of a grant set, "Custom" when edited by hand and "No
 * access" when nothing is granted.
 */
export function presetName(grants: Grants, presets: Preset[]): string {
  if (!Object.keys(normalize(grants)).length) {
    return t('connections.grants.summary.noAccess')
  }

  const preset = matchPreset(grants, presets)

  return preset ? presetLabel(preset) : t('connections.overview.rows.custom')
}

/**
 * A provider as a row.
 */
export function providerRow(provider: Provider, agents: AgentRead[], presets: Preset[]): ConnectionRow {
  const agent = agents.find((item) => item.provider?.id === provider.id)
  const tested = testLine(provider.last_test)

  return {
    key:          `provider:${provider.id}`,
    kind:         'standard',
    name:         provider.display_name,
    client:       provider.model ?? t('connections.overview.rows.noModel'),
    detail:       provider.mode === 'local' ? `${provider.local_host}:${provider.local_port}` : hostOf(provider.base_url),
    status:       provider.enabled ? { text: tested.text, tone: tested.tone } : { text: t('connections.overview.status.disabled'), tone: 'off' },
    preset:       presetName(provider.grants, presets),
    access:       [summarize(provider.grants, presets), provider.auto_approve.length ? tn('connections.overview.rows.withoutAsking', provider.auto_approve.length) : ''].filter(Boolean).join(' · '),
    lastActivity: latest(agent?.last_seen_at, provider.last_test.at),
    provider,
    token:        null,
    agents:       agent ? [agent] : [],
  }
}

/**
 * A Bridge token as a row, with the agents that connected with it.
 */
export function tokenRow(token: TokenRead, agents: AgentRead[], presets: Preset[]): ConnectionRow {
  const own = agents.filter((agent) => agent.token_id === token.id && agent.connection_type !== 'provider')
  const online = own.find((agent) => ONLINE.has(agent.status))
  const degraded = own.find((agent) => agent.status === 'degraded')
  const named = online ?? degraded ?? own[0]

  return {
    key:          `token:${token.id}`,
    kind:         'bridge',
    name:         token.name,
    client:       named?.implementation ? `${named.implementation}${named.implementation_version ? ` ${named.implementation_version}` : ''}` : t('connections.overview.rows.noClient'),
    detail:       token.prefix,
    status:       tokenStatus(token, Boolean(online), Boolean(degraded), own.length > 0),
    preset:       presetName(token.grants, presets),
    access:       summarize(token.grants, presets),
    lastActivity: latest(token.last_used_at, ...own.map((agent) => agent.last_seen_at)),
    provider:     null,
    token,
    agents:       own,
  }
}

/**
 * The status of a Bridge token in words.
 */
function tokenStatus(token: TokenRead, online: boolean, degraded: boolean, seen: boolean): ConnectionRow['status'] {
  if (token.status === 'revoked') {
    return { text: t('connections.overview.status.revoked'), tone: 'fail' }
  }

  if (token.status === 'expired') {
    return { text: t('connections.overview.status.expired'), tone: 'fail' }
  }

  if (online) {
    return { text: t('connections.overview.status.connected'), tone: 'ok' }
  }

  if (degraded) {
    return { text: t('connections.overview.status.degraded'), tone: 'warn' }
  }

  return seen ? { text: t('connections.overview.status.disconnected'), tone: 'idle' } : { text: t('connections.overview.status.waiting'), tone: 'idle' }
}

/**
 * The host of a URL, or the URL itself when it does not parse.
 */
function hostOf(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

/**
 * Every connection, most recently active first; revoked tokens only
 * when asked for.
 */
export function connectionRows(providers: Provider[], tokens: TokenRead[], agents: AgentRead[], presets: Preset[], withRevoked = false): ConnectionRow[] {
  const rows = [
    ...providers.map((provider) => providerRow(provider, agents, presets)),
    ...tokens.filter((token) => withRevoked || token.status !== 'revoked').map((token) => tokenRow(token, agents, presets)),
  ]

  return rows.sort((left, right) => (right.lastActivity ?? '').localeCompare(left.lastActivity ?? '') || left.name.localeCompare(right.name))
}
