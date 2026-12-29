import { describe, expect, it } from 'vitest'
import type { Grants, Preset } from '@/api/connectionsTypes'
import { allows, matchPreset, normalize, summarize, toggle } from '../connections/grants'
import { describeExpiry, expiryFor, relative } from '../connections/expiry'
import { mcpUrl, snippets } from '../connections/snippets'
import { SECTIONS, isLegacy, placeOf, queryOf } from '../settingsSections'

const APPLICABLE: Grants = {
  notes:     ['read', 'create', 'update', 'delete', 'export'],
  sensitive: ['read'],
  testing:   ['read', 'create', 'update', 'delete', 'execute'],
}

const PRESETS: Preset[] = [
  { key: 'read_only', label: 'Read only', description: '', grants: { notes: ['read'] } },
  { key: 'full', label: 'Full access', description: '', grants: { notes: ['read', 'create'], testing: ['read', 'execute'] } },
]

describe('grant matrix', () => {
  it('normalises order and drops empty resources', () => {
    expect(normalize({ testing: ['execute', 'read'], notes: [], files: ['read'] })).toEqual({ files: ['read'], testing: ['read', 'execute'] })
  })

  it('grants read with a change and clears a resource when read goes', () => {
    const created = toggle({}, APPLICABLE, 'notes', 'create')

    expect(created).toEqual({ notes: ['read', 'create'] })
    expect(toggle(created, APPLICABLE, 'notes', 'create')).toEqual({ notes: ['read'] })
    expect(toggle(created, APPLICABLE, 'notes', 'read')).toEqual({})
  })

  it('ignores actions that do not apply', () => {
    expect(toggle({ notes: ['read'] }, APPLICABLE, 'sensitive', 'update')).toEqual({ notes: ['read'] })
    expect(allows({ notes: ['read'] }, 'notes', 'create')).toBe(false)
  })

  it('matches presets regardless of order', () => {
    expect(matchPreset({ testing: ['execute', 'read'], notes: ['create', 'read'] }, PRESETS)?.key).toBe('full')
    expect(matchPreset({ notes: ['read', 'create'] }, PRESETS)).toBeNull()
  })

  it('summarises custom grants with what matters', () => {
    expect(summarize({ notes: ['read'] }, PRESETS)).toBe('Read only')
    expect(summarize({}, PRESETS)).toBe('No access')
    expect(summarize({ notes: ['read', 'delete'], sensitive: ['read'] }, PRESETS)).toBe('Custom · 3 grants · secrets, deletes')
  })
})

describe('expiry', () => {
  const now = new Date('2026-11-28T12:00:00Z')

  it('turns presets into ISO times and never into null', () => {
    expect(expiryFor('7', '', now)).toBe('2026-12-05T12:00:00.000Z')
    expect(expiryFor('90', '', now)).toBe('2027-02-26T12:00:00.000Z')
    expect(expiryFor('never', '', now)).toBeNull()
  })

  it('accepts a future custom date only', () => {
    expect(expiryFor('custom', '2027-01-15', now)).toBe(new Date(2027, 0, 15, 23, 59, 59).toISOString())
    expect(expiryFor('custom', '2020-01-01', now)).toBeUndefined()
    expect(expiryFor('custom', 'soon', now)).toBeUndefined()
  })

  it('describes times in both directions', () => {
    expect(relative('2026-11-30T12:00:00Z', now)).toBe('in 2d')
    expect(relative('2026-11-28T11:55:00Z', now)).toBe('5m ago')
    expect(relative(null, now)).toBe('—')
    expect(describeExpiry(null, now)).toBe('Never expires')
    expect(describeExpiry('2026-11-27T12:00:00Z', now)).toBe('Expired 1d ago')
  })
})

describe('client snippets', () => {
  it('derives the MCP URL from the API base', () => {
    expect(mcpUrl('http://127.0.0.1:5173', '/api/v1')).toBe('http://127.0.0.1:5173/api/v1/mcp')
    expect(mcpUrl('http://127.0.0.1:5173', 'http://127.0.0.1:8000/api/v1')).toBe('http://127.0.0.1:8000/mcp')
  })

  it('puts the token in every configuration', () => {
    const token = 'phm_pat_abcdefghijkl_secret'
    const launcher = { python: '/usr/bin/python3', script: '/srv/phantom/backend/mcp_server.py', base_url: 'http://127.0.0.1:8000', platform: 'linux', container: false }
    const all = snippets('http://127.0.0.1:8000/mcp', token, launcher)

    const every = snippets('http://127.0.0.1:8000/mcp', token, launcher, 'claude_code')

    expect(every.map((item) => item.key)).toEqual(['codex', 'json', 'stdio'])
    expect(every[0].text).toContain(`http_headers = { Authorization = "Bearer ${token}" }`)
    expect(every.some((item) => item.text.includes('claude mcp add'))).toBe(false)
    expect(all.map((item) => item.key)).toEqual(['json', 'stdio'])
    expect(JSON.parse(all[0].text).mcpServers.phantom).toEqual({ type: 'http', url: 'http://127.0.0.1:8000/mcp', headers: { Authorization: `Bearer ${token}` } })
    expect(JSON.parse(all[1].text).mcpServers.phantom).toEqual({
      command: '/usr/bin/python3',
      args:    ['/srv/phantom/backend/mcp_server.py'],
      env:     { PHANTOM_URL: 'http://127.0.0.1:8000', PHANTOM_MCP_TOKEN: token },
    })
    expect(snippets('http://127.0.0.1:8000/mcp', token).map((item) => item.key)).toEqual(['json'])
    expect(snippets('http://127.0.0.1:8000/mcp', token, launcher, 'codex').map((item) => item.key)).toEqual(['codex'])
  })
})

describe('settings sections', () => {
  it('reads ?section= and ?tab=, falling back to AI & Agents', () => {
    expect(placeOf({})).toEqual({ section: 'ai', tab: 'connections', add: null })
    expect(placeOf({ section: 'admin' }).section).toBe('ai')
    expect(placeOf({ section: 'proxy' }).section).toBe('proxy')
    expect(placeOf({ section: 'ai', tab: 'access' })).toEqual({ section: 'ai', tab: 'access', add: null })
    expect(placeOf({ section: 'ai', tab: 'nope' }).tab).toBe('connections')
    expect(placeOf({ section: 'ai', new: 'bridge' }).add).toBe('bridge')
    expect(SECTIONS.map((entry) => entry.key)).toEqual(['ai', 'privacy', 'appearance', 'programs', 'proxy', 'scans', 'cves', 'webhooks', 'plugins', 'environments', 'diagnostics'])
    expect(placeOf({ section: 'appearance' }).section).toBe('appearance')
    expect(placeOf({ section: 'environments' }).section).toBe('environments')
    expect(queryOf('appearance')).toEqual({ section: 'appearance' })
  })

  it('sends the earlier Connections addresses to the tab that holds them', () => {
    expect(placeOf({ section: 'tokens', new: '1' })).toEqual({ section: 'ai', tab: 'access', add: 'bridge' })
    expect(placeOf({ section: 'providers' })).toEqual({ section: 'ai', tab: 'connections', add: null })
    expect(placeOf({ section: 'agents' }).tab).toBe('connections')
    expect(placeOf({ section: 'permissions' }).tab).toBe('access')
    expect(isLegacy({ section: 'tokens' }) && !isLegacy({ section: 'ai' })).toBe(true)
    expect(queryOf('ai', 'activity')).toEqual({ section: 'ai', tab: 'activity' })
    expect(queryOf('privacy')).toEqual({ section: 'privacy' })
  })
})
