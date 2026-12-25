import { describe, expect, it, vi } from 'vitest'
import { signatureGroupMenu } from '@/utils/menus/signature'

const store: { items: unknown[] } = { items: [] }

vi.mock('@/stores/templates', () => ({ useTemplatesStore: () => store }))

const { GROUP_ROWS, matchesSignature, useSignatureList } = await import('@/composables/useSignatureList')

const template = {
  id: '1', pk: 1, signature_id: 'fuzz-param-sqli', name: 'SQL Injection - Parameter Fuzzing', severity: 'medium',
  category: 'fuzzing', tags: ['sqli', 'injection'], is_active: true, execution_count: 0, success_count: 0,
  version: '1.0', author: 'Phantom', description: '', source: 'builtin',
} as const

describe('matchesSignature', () => {
  it('matches name, id and tags, ignoring case', () => {
    expect(matchesSignature(template as never, '')).toBe(true)
    expect(matchesSignature(template as never, 'sql inj')).toBe(true)
    expect(matchesSignature(template as never, 'param-sqli')).toBe(true)
    expect(matchesSignature(template as never, 'injection')).toBe(true)
    expect(matchesSignature(template as never, 'xss')).toBe(false)
  })
})

describe('imported signatures', () => {
  it('have a group of their own, are not counted as written by you, and a long group opens', () => {
    store.items = [
      { ...template, id: 'mine', category: 'custom', source: 'user' },
      ...Array.from({ length: GROUP_ROWS + 5 }, (_, index) => ({ ...template, id: `n${index}`, category: 'nuclei', source: 'user' })),
    ]

    const { counts, filter, groups, openGroup } = useSignatureList()

    expect(counts.value).toMatchObject({ custom: 1, imported: GROUP_ROWS + 5 })

    filter.value = 'imported'

    expect(groups.value.map((group) => [group.category, group.items.length, group.shown.length])).toEqual([['nuclei', GROUP_ROWS + 5, GROUP_ROWS]])

    openGroup('nuclei')

    expect(groups.value[0]?.shown.length).toBe(GROUP_ROWS + 5)
  })

  it('offer to delete a group only when none is built in', () => {
    const mine = { ...template, source: 'user' }

    expect(signatureGroupMenu([mine] as never).map((item) => item.id)).toEqual(['off', 'delete'])
    expect(signatureGroupMenu([mine, { ...template, is_active: false }] as never).map((item) => item.id)).toEqual(['on', 'off'])
  })
})
