import { describe, expect, it } from 'vitest'
import type { AgentRead } from '@/api/connectionsTypes'
import type { Conversation } from '@/api/bridgeTypes'
import type { ProviderPreset } from '@/api/providerTypes'
import { agentTitle, confirmReason, isProviderAgent, sensitiveRefs } from '../agent/sharing'
import { askingGrants, autoApproveShown, draftFrom, draftProblem, endpointOf, formatEstimate, formatTokens, modeOf, numberOrNull, secretRequired, testLine } from '../connections/providers'

const OLLAMA: ProviderPreset = {
  kind:         'ollama',
  label:        'Ollama',
  adapter:      'openai_compat',
  base_url:     'http://127.0.0.1:11434/v1',
  mode:         'local',
  needs_secret: false,
  hint:         'Ollama on this machine',
}

const OPENAI: ProviderPreset = { ...OLLAMA, kind: 'openai', label: 'OpenAI', base_url: 'https://api.openai.com/v1', mode: 'remote', needs_secret: true }

describe('what the agent is called', () => {
  it('is Phantom for a model it runs, and its own name otherwise', () => {
    expect(agentTitle({ connection_type: 'provider', display_name: 'OpenAI-compatible', provider: { id: 1 } } as unknown as AgentRead)).toBe('Phantom')
    expect(agentTitle({ connection_type: 'mcp', display_name: 'Claude Code', provider: null } as unknown as AgentRead)).toBe('Claude Code')
    expect(agentTitle(null)).toBeNull()
  })
})

describe('provider endpoints', () => {
  it('reads the host and port a local provider authorises', () => {
    expect(endpointOf('http://127.0.0.1:11434/v1')).toEqual({ scheme: 'http', host: '127.0.0.1', port: 11434 })
    expect(endpointOf('https://api.openai.com/v1')).toEqual({ scheme: 'https', host: 'api.openai.com', port: 443 })
    expect(endpointOf('http://[::1]:1234')).toEqual({ scheme: 'http', host: '::1', port: 1234 })
    expect(endpointOf('ftp://x')).toBeNull()
    expect(endpointOf('not a url')).toBeNull()
  })

  it('refuses drafts that cannot be saved', () => {
    const local = draftFrom(OLLAMA)
    const remote = draftFrom(OPENAI)

    expect(draftProblem(local, false, false, false)).toBe('Confirm 127.0.0.1:11434')
    expect(draftProblem(local, true, false, false)).toBeNull()
    expect(draftProblem(remote, true, true, false)).toBe('Paste the API key')
    expect(draftProblem({ ...remote, secret: 'sk-x' }, true, true, false)).toBeNull()
    expect(draftProblem({ ...remote, baseUrl: 'http://api.openai.com/v1', secret: 'k' }, true, true, false)).toBe('Remote providers use https')
    expect(draftProblem(remote, true, true, true)).toBeNull()
  })

  it('parses optional numbers', () => {
    expect(numberOrNull('')).toBeNull()
    expect(numberOrNull(' 2048 ')).toBe(2048)
    expect(numberOrNull('abc')).toBeNull()
  })
})

describe('provider status and usage', () => {
  it('says how the last test went', () => {
    expect(testLine({ at: null, ok: null, code: null, message: null }).tone).toBe('idle')
    expect(testLine({ at: 'x', ok: true, code: null, message: null })).toEqual({ text: 'Connected', tone: 'ok' })
    expect(testLine({ at: 'x', ok: false, code: 'egress_refused', message: 'no' })).toEqual({ text: 'Blocked by the egress guard', tone: 'fail' })
  })

  it('keeps actual tokens and estimates apart', () => {
    expect(formatTokens(950)).toBe('950')
    expect(formatTokens(12_400)).toBe('12.4k')
    expect(formatTokens(3_200_000)).toBe('3.2M')
    expect(formatEstimate(null)).toBe('—')
    expect(formatEstimate(0.00123)).toBe('≈ $0.0012')
    expect(formatEstimate(1.5)).toBe('≈ $1.50')
  })

  it('offers only granted actions beyond reading without asking', () => {
    expect(askingGrants({ notes: ['read', 'create'], findings: ['read', 'update'], bridge: ['read', 'create'] })).toEqual(['findings.update', 'notes.create'])
    expect(askingGrants({ notes: ['read'] })).toEqual([])
  })

  it('counts only the shown switches, so a stored list with Bridge entries never exceeds the total', () => {
    const grants = { notes: ['read', 'create'], findings: ['read', 'update'], bridge: ['read', 'create', 'update', 'delete', 'execute'] }
    const autoApprove = ['notes.create', 'findings.update', 'bridge.create', 'bridge.update', 'bridge.delete', 'bridge.execute']

    expect(autoApproveShown(autoApprove, grants)).toBe(2)
    expect(autoApproveShown(autoApprove, grants)).toBeLessThanOrEqual(askingGrants(grants).length)
    expect(autoApproveShown(['bridge.create'], grants)).toBe(0)
  })
})

describe('what a provider message shares', () => {
  const confirmed = { sharing_confirmed_at: '2026-11-28T10:00:00Z' } as Conversation

  it('asks before the first message and for sensitive references', () => {
    expect(confirmReason(null, [])).toBeNull()
    expect(confirmReason({ sharing_confirmed_at: null } as Conversation, [{ kind: 'flow', id: 1 }])).toBe('sensitive')
    expect(confirmReason(confirmed, [{ kind: 'note', id: 1 }])).toBeNull()
    expect(confirmReason(confirmed, [{ kind: 'flow', id: 1 }])).toBe('sensitive')
    expect(sensitiveRefs([{ kind: 'flow', id: 1 }, { kind: 'note', id: 2 }, { kind: 'file', id: 'f' }])).toHaveLength(2)
  })

  it('recognises provider agents', () => {
    expect(isProviderAgent({ connection_type: 'provider', provider: { id: 1, kind: 'ollama', model: 'm', mode: 'local' } } as AgentRead)).toBe(true)
    expect(isProviderAgent({ connection_type: 'bridge' } as AgentRead)).toBe(false)
    expect(isProviderAgent(undefined)).toBe(false)
  })
})

describe('address and key', () => {
  it.each([
    ['http://127.0.0.1:3456/v1', 'local'],
    ['http://localhost:1234/v1', 'local'],
    ['http://192.168.1.20:8000/v1', 'local'],
    ['http://gpu-box:8000/v1', 'local'],
    ['https://api.example.com/v1', 'remote'],
    ['https://', null],
  ])('%s is %s', (url, mode) => {
    expect(modeOf(url)).toBe(mode)
  })

  it('asks for a key only at the provider\'s own address', () => {
    expect(secretRequired(OPENAI, 'https://api.openai.com/v1')).toBe(true)
    expect(secretRequired(OPENAI, 'http://127.0.0.1:3456/v1')).toBe(false)
    expect(secretRequired(OLLAMA, 'http://127.0.0.1:11434/v1')).toBe(false)
  })
})
