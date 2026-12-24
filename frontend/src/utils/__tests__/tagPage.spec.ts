import { describe, expect, it } from 'vitest'
import type { Annotation } from '@/api/annotationTypes'
import { groupByKind, historyLink, idParam, joinObjects, noteExcerpt, tagPath } from '../tagPage'

function annotation(kind: Annotation['object_kind'], id: number, note: string | null = null): Annotation {
  return {
    id:          id,
    object_kind: kind,
    object_id:   id,
    bookmarked:  false,
    note,
    tag_ids:     [3],
    actor:       'user',
    created_at:  null,
    updated_at:  null,
  }
}

describe('tag page helpers', () => {
  it('builds the tag route and History links', () => {
    expect(tagPath(3)).toBe('/tags/3')
    expect(historyLink(3)).toEqual({ path: '/proxy', query: { tag: '3' } })
    expect(historyLink(3, 812)).toEqual({ path: '/proxy', query: { tag: '3', flow: '812' } })
  })

  it('groups annotations by kind and keeps order', () => {
    const groups = groupByKind([annotation('flow', 2), annotation('finding', 9), annotation('flow', 1), annotation('target', 4)])

    expect(groups.flow.map((item) => item.object_id)).toEqual([2, 1])
    expect(groups.target.map((item) => item.object_id)).toEqual([4])
    expect(groups.finding.map((item) => item.object_id)).toEqual([9])
  })

  it('joins objects and keeps rows whose object is missing', () => {
    const rows = joinObjects([annotation('target', 4), annotation('target', 5)], [{ id: 4, name: 'meta.com' }])

    expect(rows[0]!.object).toEqual({ id: 4, name: 'meta.com' })
    expect(rows[1]!.object).toBeNull()
  })

  it('shortens notes to one readable line', () => {
    expect(noteExcerpt(null)).toBe('')
    expect(noteExcerpt('  first line\n second  ')).toBe('first line second')
    expect(noteExcerpt('x'.repeat(200), 20)).toHaveLength(20)
    expect(noteExcerpt('x'.repeat(200), 20).endsWith('…')).toBe(true)
  })

  it('reads ids from route params', () => {
    expect(idParam('7')).toBe(7)
    expect(idParam(['8'])).toBe(8)
    expect(idParam('0')).toBeNull()
    expect(idParam('abc')).toBeNull()
    expect(idParam(undefined)).toBeNull()
  })
})
