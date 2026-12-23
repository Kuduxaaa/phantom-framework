import { describe, expect, it } from 'vitest'
import type { Note, NoteSummary } from '@/api/notesTypes'
import { maskText } from '../secrets'
import { ageGroups, duplicateInput, filterNotes, groupNotes, highlight, resultLine, searchWords, sortNotes } from '../notes/listView'

function note(id: number, extra: Partial<NoteSummary> = {}): NoteSummary {
  return {
    id, vault_id: 1, folder_id: null, title: `Note ${id}`, excerpt: '', pinned: false, template: null, actor: 'user',
    tag_ids: [], size: 0, tasks_total: 0, tasks_done: 0, link_count: 0,
    created_at: `2026-11-0${id}T00:00:00Z`, updated_at: `2026-11-1${id}T00:00:00Z`, archived_at: null, ...extra,
  }
}

describe('filterNotes', () => {
  it('keeps notes with open tasks or written by an agent', () => {
    const notes = [note(1, { tasks_total: 2, tasks_done: 2 }), note(2, { tasks_total: 3, tasks_done: 1 }), note(3, { actor: 'agent' })]

    expect(filterNotes(notes, { openTasks: true, agent: false }).map((item) => item.id)).toEqual([2])
    expect(filterNotes(notes, { openTasks: false, agent: true }).map((item) => item.id)).toEqual([3])
    expect(filterNotes(notes, { openTasks: false, agent: false })).toHaveLength(3)
  })
})

describe('sortNotes', () => {
  const notes = [note(1, { title: 'beta', tasks_total: 1 }), note(2, { title: 'Alpha' }), note(3, { title: 'gamma 10', tasks_total: 4, tasks_done: 1 })]

  it('orders by each sort', () => {
    expect(sortNotes(notes, 'updated').map((item) => item.id)).toEqual([3, 2, 1])
    expect(sortNotes(notes, 'created').map((item) => item.id)).toEqual([3, 2, 1])
    expect(sortNotes(notes, 'title').map((item) => item.title)).toEqual(['Alpha', 'beta', 'gamma 10'])
    expect(sortNotes(notes, 'tasks').map((item) => item.id)).toEqual([3, 1, 2])
  })

  it('groups pinned notes first without losing order', () => {
    const grouped = groupNotes([note(1), note(2, { pinned: true }), note(3)])

    expect(grouped.pinned.map((item) => item.id)).toEqual([2])
    expect(grouped.rest.map((item) => item.id)).toEqual([1, 3])
  })
})

describe('ageGroups', () => {
  it('groups by the last edit and leaves out empty groups', () => {
    const now = new Date(2026, 10, 20, 12)
    const at = (day: number): string => new Date(2026, 10, day, 9).toISOString()
    const groups = ageGroups([note(1, { updated_at: at(20) }), note(2, { updated_at: at(19) }), note(3, { updated_at: at(15) }), note(4, { updated_at: '2025-01-01T00:00:00Z' })], now)

    expect(groups.map((group) => [group.label, group.items.map((item) => item.id)])).toEqual([
      ['Today', [1]],
      ['Yesterday', [2]],
      ['Previous 7 days', [3]],
      ['Older', [4]],
    ])
  })
})

describe('highlight', () => {
  it('marks every search word, case-insensitively, merging overlaps', () => {
    expect(highlight('JWT leak in jwt parser', 'jwt pars')).toEqual([
      { text: 'JWT', hit: true },
      { text: ' leak in ', hit: false },
      { text: 'jwt', hit: true },
      { text: ' ', hit: false },
      { text: 'pars', hit: true },
      { text: 'er', hit: false },
    ])
    expect(highlight('abcabc', 'abc bca')).toEqual([{ text: 'abcabc', hit: true }])
  })

  it('works on masked text and never brings back a hidden secret', () => {
    const shown = maskText('token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl')
    const segments = highlight(shown, 'eyJhbGci')

    expect(segments.map((segment) => segment.text).join('')).toBe(shown)
    expect(segments.some((segment) => segment.hit)).toBe(false)
  })

  it('splits search words', () => {
    expect(searchWords('  JWT  jwt  token ')).toEqual(['jwt', 'token'])
    expect(highlight('', 'x')).toEqual([])
  })
})

describe('duplicateInput', () => {
  it('copies body, folder, template and tags under a (copy) title', () => {
    const source = { ...note(5, { folder_id: 3, template: 'journal', tag_ids: [1, 2], title: 'x'.repeat(200) }), body: 'Body', links: [], backlinks: [], revision_count: 0 } as Note
    const input = duplicateInput(source)

    expect(input).toMatchObject({ body: 'Body', folder_id: 3, template: 'journal', tag_ids: [1, 2] })
    expect(input.title!.endsWith(' (copy)')).toBe(true)
    expect(input.title!.length).toBe(200)
  })
})

describe('resultLine', () => {
  it('counts results', () => {
    expect(resultLine(1, false, ' jwt ')).toBe('1 note matches “jwt”')
    expect(resultLine(3, true, 'jwt')).toBe('3+ notes match “jwt”')
  })
})
