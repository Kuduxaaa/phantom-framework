import { describe, expect, it } from 'vitest'
import { csvColumnValue, decodeDelimiter, exportUrl, groupBuiltins, hasMaskedSecret, looksLikeId, nextSelection, suggestedListRef, toSelection } from '../payloads'
import type { PayloadCollection } from '@/api/payloadTypes'
import { placeholder } from '../secrets'

describe('decodeDelimiter', () => {
  it.each([
    ['||', '||'],
    ['\\r\\n', '\r\n'],
    ['\\t', '\t'],
    ['\\0', '\0'],
    ['\\x1e', '\x1e'],
    ['\\u2028', ' '],
    ['a\\\\b', 'a\\b'],
  ])('decodes %j', (raw, value) => {
    expect(decodeDelimiter(raw)).toEqual({ value })
  })

  it.each([[''], ['\\q'], ['\\x1'], ['x'.repeat(65)]])('rejects %j', (raw) => {
    expect(decodeDelimiter(raw)).toHaveProperty('error')
  })
})

describe('exportUrl', () => {
  it('builds vault-tree links with the separator only where it applies', () => {
    expect(exportUrl(1, 3, 'txt')).toBe('/api/v1/vaults/1/payloads/collections/3/export?format=txt&separator=newline')
    expect(exportUrl(1, 3, 'json', 'comma')).toBe('/api/v1/vaults/1/payloads/collections/3/export?format=json')
    expect(exportUrl(2, 9, 'txt', 'custom', '\\r\\n')).toBe(
      '/api/v1/vaults/2/payloads/collections/9/export?format=txt&separator=custom&delimiter=%5Cr%5Cn',
    )
  })
})

describe('nextSelection', () => {
  const start = new Set([2])

  it('selects, toggles and extends', () => {
    expect([...nextSelection(start, 5, 2, 'single')]).toEqual([5])
    expect([...nextSelection(start, 5, 2, 'toggle')].sort()).toEqual([2, 5])
    expect([...nextSelection(start, 2, 2, 'toggle')]).toEqual([])
    expect([...nextSelection(start, 5, 2, 'range')].sort()).toEqual([2, 3, 4, 5])
    expect([...nextSelection(new Set(), 1, 4, 'range')].sort()).toEqual([1, 2, 3, 4])
  })
})

describe('toSelection', () => {
  it('compresses indices into end-exclusive ranges', () => {
    expect(toSelection([5, 1, 2, 3, 9], 20)).toEqual({ ranges: [{ start: 1, end: 4 }, { start: 5, end: 6 }, { start: 9, end: 10 }] })
    expect(toSelection([0, 1, 2], 3)).toEqual({ all: true })
    expect(toSelection([], 3)).toEqual({ ranges: [] })
  })
})

describe('hasMaskedSecret', () => {
  it('recognises the shared placeholder only', () => {
    expect(hasMaskedSecret(`Bearer ${placeholder('abcdefgh', 'Bearer')}`)).toBe(true)
    expect(hasMaskedSecret(placeholder('x'.repeat(2000), 'JWT'))).toBe(true)
    expect(hasMaskedSecret('<svg onload=alert(1)>')).toBe(false)
    expect(hasMaskedSecret('••• not a placeholder')).toBe(false)
  })
})

describe('csvColumnValue', () => {
  it('maps blank, numbers and header names', () => {
    expect(csvColumnValue('', false)).toBeNull()
    expect(csvColumnValue(' 1 ', false)).toBe(0)
    expect(csvColumnValue('3', true)).toBe(2)
    expect(csvColumnValue('payload', true)).toBe('payload')
    expect(csvColumnValue('payload', false)).toBeNull()
  })
})

describe('looksLikeId', () => {
  it.each(['1', '42', '2147483648', '00000000-0000-0000-0000-000000000000', 'ffffffffffffffffffffffff', 'a1b2c3d4e5f6a7b8', 'aB3xY7qP0mN2kL9w'])('accepts %s', (value) => {
    expect(looksLikeId(value)).toBe(true)
  })

  it.each(['', 'v1', 'v2024', 'users', 'search', 'report', 'abcdefghijklmnop'])('rejects %s', (value) => {
    expect(looksLikeId(value)).toBe(false)
  })
})

describe('suggestedListRef', () => {
  it.each([
    ['4815', 'object-ids'],
    ['ffffffffffffffffffffffff', 'object-ids'],
    ['https://example.com/a', 'open-redirect'],
    ['//evil.example', 'open-redirect'],
    ['/var/www/page', 'path-traversal'],
    ['a/b/c', 'path-traversal'],
  ])('suggests %s -> %s', (base, slug) => {
    expect(suggestedListRef(base)).toBe(slug)
  })

  it.each(['', 'alice', 'blue'])('suggests nothing for %j', (base) => {
    expect(suggestedListRef(base)).toBeNull()
  })
})

describe('groupBuiltins', () => {
  const collection = (over: Partial<PayloadCollection>): PayloadCollection => ({
    id: 1, uid: 'u', vault_id: null, scope: 'global', name: 'n', description: null, category: null,
    tags: [], origin: 'manual', source_ref: null, actor: 'user', builtin: false, read_only: false,
    item_count: 1, total_bytes: 1, archived: false, archived_at: null, created_at: '', updated_at: null,
    ...over,
  })

  it('keeps only built-ins, orders groups by purpose and drops empties', () => {
    const groups = groupBuiltins([
      collection({ id: 1, builtin: true, read_only: true, category: 'xss', name: 'X' }),
      collection({ id: 2, builtin: true, read_only: true, category: 'idor', name: 'I' }),
      collection({ id: 3, builtin: false, category: 'xss', name: 'mine' }),
      collection({ id: 4, builtin: true, read_only: true, category: 'weird', name: 'W' }),
    ])

    expect(groups.map((group) => group.label)).toEqual(['Object IDs', 'Cross-site scripting', 'Other'])
    expect(groups.at(-1)!.items[0]!.name).toBe('W')
  })
})
