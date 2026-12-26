import { reactive } from 'vue'
import { describe, expect, it, vi } from 'vitest'
import { signatureGroupMenu } from '@/utils/menus/signature'

const row = (pk: number, category: string, source = 'builtin') => ({ id: String(pk), pk, name: `Signature ${pk}`, category, source, is_active: true })
const group = (name: string, total: number, builtin = total) => ({ name, total, builtin, active: total })

const store = reactive({
  items:  [row(10, 'custom', 'user'), row(1, 'fuzzing'), row(2, 'fuzzing')],
  groups: [group('custom', 1, 0), group('fuzzing', 9000)],
  total:  9001,
  query:  '',
  kind:   'all',
  match:  { search: 'sql', kind: 'all' },
  load:   vi.fn(async () => undefined),
})

vi.mock('@/stores/templates', () => ({ useTemplatesStore: () => store }))
vi.mock('@/stores/ui', () => ({ useUiStore: () => ({ fail: vi.fn() }) }))

const { useSignatureList } = await import('@/composables/useSignatureList')

describe('the signature list', () => {
  it('puts a heading with the count of all that match before each group', () => {
    const { entries } = useSignatureList()

    expect(entries.value.map((entry) => (entry.group ? `${entry.group.name} ${entry.group.total}` : entry.template.pk)))
      .toEqual(['custom 1', 10, 'fuzzing 9000', 1, 2])
  })

  it('selects rows by id, and all of them as the search, loaded or not', () => {
    const list = useSignatureList()

    list.pick(10, 'toggle')
    expect([list.count.value, list.deletable.value]).toEqual([1, true])

    list.pick(2, 'range')
    expect(list.target.value).toEqual({ ids: [10, 1, 2] })
    expect(list.deletable.value).toBe(false)

    list.selectAll()
    expect([list.count.value, list.target.value, list.isSelected(777)]).toEqual([9001, { match: store.match }, true])

    list.clear()
    expect(list.count.value).toBe(0)
  })

  it('offers to delete a group only when none is built in', () => {
    expect(signatureGroupMenu(group('custom', 2, 0)).map((item) => item.id)).toEqual(['off', 'delete'])
    expect(signatureGroupMenu({ ...group('fuzzing', 2), active: 1 }).map((item) => item.id)).toEqual(['on', 'off'])
  })
})
