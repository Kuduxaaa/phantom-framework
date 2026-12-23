import { describe, expect, it } from 'vitest'
import type { AgentRead, Preset, TokenRead } from '@/api/connectionsTypes'
import type { ModelInfo, Provider } from '@/api/providerTypes'
import { discoveryBody, preferredModel } from '../connections/discovery'
import { attentionSteps } from '../connections/nextSteps'
import { draftFrom } from '../connections/providers'
import { rowMenu } from '../connections/rowMenu'
import { connectionRows } from '../connections/unified'

const PRESETS: Preset[] = [
  { key: 'read_only', label: 'Read only', description: '', grants: { notes: ['read'] } },
  { key: 'full_access', label: 'Full access', description: '', grants: { notes: ['read', 'create', 'update', 'delete', 'export'] } },
]

function provider(over: Partial<Provider> = {}): Provider {
  return {
    id: 1, display_name: 'Local LLM', kind: 'openai_compatible', base_url: 'http://127.0.0.1:9999/v1', mode: 'local',
    local_host: '127.0.0.1', local_port: 9999, model: 'tiny', enabled: true, has_secret: false, secret_last4: null,
    grants: { notes: ['read'] }, auto_approve: [], last_test: { at: '2026-11-28T10:00:00Z', ok: true, code: null, message: null },
    ...over,
  } as unknown as Provider
}

function token(over: Partial<TokenRead> = {}): TokenRead {
  return {
    id: 3, name: 'Claude Code', description: null, prefix: 'phm_pat_abc…', status: 'active', grants: { notes: ['read', 'create', 'update', 'delete', 'export'] },
    preset: 'full_access', all_vaults: true, vault_ids: [], created_at: null, expires_at: null, last_used_at: null, last_used_ip: null,
    revoked_at: null, revoked_reason: null, rotated_from_id: null, agent_count: 0, ...over,
  }
}

function agent(over: Partial<AgentRead> = {}): AgentRead {
  return {
    id: 'agt_1', display_name: 'claude-code', implementation: 'claude-code', implementation_version: '2.1', connection_type: 'mcp',
    protocol_version: null, declared_capabilities: {}, granted: {}, all_vaults: true, vault_ids: [], status: 'connected', token_id: 3,
    token_name: 'Claude Code', token_prefix: 'phm_pat_abc…', token_expires_at: null, first_seen_at: null, last_seen_at: '2026-11-28T11:00:00Z',
    last_ip: null, open_streams: 1, ...over,
  }
}

describe('unified connections', () => {
  it('lists providers and Bridge tokens as one list, newest activity first', () => {
    const rows = connectionRows([provider()], [token(), token({ id: 4, name: 'Old', status: 'revoked' })], [agent()], PRESETS)

    expect(rows.map((row) => [row.kind, row.name, row.status.text, row.access])).toEqual([
      ['bridge', 'Claude Code', 'Connected', 'Full access'],
      ['standard', 'Local LLM', 'Connected', 'Read only'],
    ])
    expect(rows[0]!.client).toBe('claude-code 2.1')
    expect(connectionRows([], [token({ id: 4, status: 'revoked' })], [], PRESETS, true)[0]!.status).toEqual({ text: 'Revoked', tone: 'fail' })
  })

  it('says when a token waits for its first client and when a provider is off', () => {
    const [waiting] = connectionRows([], [token()], [], PRESETS)
    const [off] = connectionRows([provider({ enabled: false })], [], [], PRESETS)

    expect(waiting!.status.text).toBe('Waiting for the first connection')
    expect(waiting!.client).toBe('No client yet')
    expect(off!.status).toEqual({ text: 'Disabled', tone: 'off' })
  })
})

describe('connection row menu', () => {
  it('builds one list of actions per kind, reused by the ⋯ and right-click menus', () => {
    const [provided] = connectionRows([provider({ enabled: false })], [], [], PRESETS)
    const [online] = connectionRows([], [token()], [agent()], PRESETS)
    const [idle] = connectionRows([], [token()], [], PRESETS)

    expect(rowMenu(provided!).map((item) => item.action)).toEqual(['edit', 'test', 'enable', 'confirm'])
    expect(rowMenu(online!).map((item) => item.action)).toEqual(['edit', 'rotate', 'disconnect', 'confirm'])
    expect(rowMenu(idle!).map((item) => item.label)).toEqual(['Edit permissions', 'Rotate token and show setup', 'Revoke…'])
    expect(rowMenu(connectionRows([], [token({ status: 'revoked' })], [], PRESETS, true)[0]!)).toEqual([])
  })

  it('names the preset shortly and keeps the full summary for the tooltip', () => {
    const [row] = connectionRows([], [token({ grants: { notes: ['read'], testing: ['read', 'execute'] } })], [], PRESETS)

    expect(row!.preset).toBe('Custom')
    expect(row!.access).toBe('Custom · 3 grants · testing')
    expect(connectionRows([], [token({ grants: {} })], [], PRESETS)[0]!.preset).toBe('No access')
  })
})

describe('what needs the user', () => {
  it('puts waiting approvals before failing providers', () => {
    const steps = attentionSteps([provider({ last_test: { at: null, ok: false, code: 'auth', message: 'Bad key' } })], 2)

    expect(steps.map((step) => step.label)).toEqual(['Review', 'Test again'])
    expect(steps[1]).toMatchObject({ text: 'Bad key', targetId: 1 })
  })

  it('says nothing while everything works or the provider is off', () => {
    expect(attentionSteps([provider(), provider({ enabled: false, last_test: { at: null, ok: false, code: 'auth', message: null } })], 0)).toEqual([])
  })
})

describe('model discovery', () => {
  const OPENAI = { kind: 'openai' as const, label: 'OpenAI', adapter: 'openai_compat', base_url: 'https://api.openai.com/v1', mode: 'remote' as const, needs_secret: true, hint: '' }

  it('waits for a valid address, the key and a confirmed local host', () => {
    const draft = draftFrom(OPENAI)

    expect(discoveryBody({ draft, confirmed: false, needsSecret: true, original: null })).toBeNull()
    expect(discoveryBody({ draft: { ...draft, secret: 'sk-1' }, confirmed: false, needsSecret: true, original: null })).toEqual({
      kind: 'openai', base_url: 'https://api.openai.com/v1', mode: 'remote', local_confirmed: false, secret: 'sk-1',
    })

    const local = { ...draft, kind: 'ollama' as const, mode: 'local' as const, baseUrl: 'http://127.0.0.1:11434/v1' }

    expect(discoveryBody({ draft: local, confirmed: false, needsSecret: false, original: null })).toBeNull()
    expect(discoveryBody({ draft: local, confirmed: true, needsSecret: false, original: null })?.local_confirmed).toBe(true)
    expect(discoveryBody({ draft: { ...draft, baseUrl: 'http://api.openai.com/v1', secret: 'x' }, confirmed: true, needsSecret: true, original: null })).toBeNull()
  })

  it('uses a stored key only for the unchanged address', () => {
    const stored = provider({ id: 7, kind: 'openai', mode: 'remote', base_url: 'https://api.openai.com/v1', has_secret: true })
    const draft = draftFrom(OPENAI)

    expect(discoveryBody({ draft, confirmed: false, needsSecret: true, original: stored })?.provider_id).toBe(7)
    expect(discoveryBody({ draft: { ...draft, baseUrl: 'https://other.example/v1' }, confirmed: false, needsSecret: true, original: stored })).toBeNull()
  })

  it('preselects the chosen model when offered, else the first chat model', () => {
    const models: ModelInfo[] = [{ id: 'text-embedding-3', label: 'e', context_limit: null }, { id: 'gpt-4o-mini', label: 'g', context_limit: null }]

    expect(preferredModel(models, '')).toBe('gpt-4o-mini')
    expect(preferredModel(models, 'text-embedding-3')).toBe('text-embedding-3')
    expect(preferredModel([], 'typed')).toBe('typed')
  })
})
