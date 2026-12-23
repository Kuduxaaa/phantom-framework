/**
 * Pure helpers for the notes list: the open-task and agent filters
 * (also sent to the backend; applied here too so notes changed live
 * leave the list when they stop matching), sorting, the Pinned
 * group, search-word highlighting and the payload of a duplicate.
 *
 * Highlighting works on the text as shown (already masked), so it can
 * never reveal a hidden credential.
 */

import type { Note, NoteInput, NoteSummary, NoteTemplateName } from '@/api/notesTypes'

export type NoteSort = 'updated' | 'created' | 'title' | 'tasks'

export const NOTE_SORTS: { value: NoteSort; label: string }[] = [
  { value: 'updated', label: 'Last edited' },
  { value: 'created', label: 'Created' },
  { value: 'title',   label: 'Title A–Z' },
  { value: 'tasks',   label: 'Open tasks' },
]

export const NOTE_TEMPLATES: { value: NoteTemplateName; label: string }[] = [
  { value: 'journal',    label: 'Journal' },
  { value: 'hypothesis', label: 'Hypothesis' },
  { value: 'checklist',  label: 'Checklist' },
  { value: 'timeline',   label: 'Timeline' },
  { value: 'finding',    label: 'Finding write-up' },
]

export interface ClientFilter {
  openTasks: boolean
  agent:     boolean
}

export interface Segment {
  text: string
  hit:  boolean
}

/**
 * Open tasks of a note.
 */
export function openTasks(note: NoteSummary): number {
  return Math.max(0, note.tasks_total - note.tasks_done)
}

/**
 * Keep the notes the client-side filters allow.
 */
export function filterNotes(notes: NoteSummary[], filter: ClientFilter): NoteSummary[] {
  return notes.filter((note) => (!filter.openTasks || openTasks(note) > 0) && (!filter.agent || note.actor === 'agent'))
}

function time(value: string | null): number {
  return value ? Date.parse(value) : 0
}

/**
 * Notes in the chosen order; ties fall back to the last edit, newest
 * first, then to the id so the order is stable.
 */
export function sortNotes(notes: NoteSummary[], sort: NoteSort): NoteSummary[] {
  const byUpdated = (a: NoteSummary, b: NoteSummary): number => time(b.updated_at) - time(a.updated_at) || b.id - a.id

  const compare: Record<NoteSort, (a: NoteSummary, b: NoteSummary) => number> = {
    updated: byUpdated,
    created: (a, b) => time(b.created_at) - time(a.created_at) || byUpdated(a, b),
    title:   (a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base', numeric: true }) || byUpdated(a, b),
    tasks:   (a, b) => openTasks(b) - openTasks(a) || byUpdated(a, b),
  }

  return [...notes].sort(compare[sort])
}

/**
 * Pinned notes first, as their own group, then the rest.
 */
export function groupNotes(notes: NoteSummary[]): { pinned: NoteSummary[]; rest: NoteSummary[] } {
  return { pinned: notes.filter((note) => note.pinned), rest: notes.filter((note) => !note.pinned) }
}

export interface NoteGroup {
  label: string
  items: NoteSummary[]
}

const DAY_MS = 86_400_000

/**
 * Notes by when they were last edited, counted in calendar days: Today,
 * Yesterday, the last 7 and 30 days, then Older. Empty groups are left
 * out and the given order is kept.
 */
export function ageGroups(notes: NoteSummary[], now: Date = new Date()): NoteGroup[] {
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
  const limits: [string, number][] = [
    ['Today',            today],
    ['Yesterday',        today - DAY_MS],
    ['Previous 7 days',  today - 7 * DAY_MS],
    ['Previous 30 days', today - 30 * DAY_MS],
    ['Older',            -Infinity],
  ]
  const groups = limits.map(([label]) => ({ label, items: [] as NoteSummary[] }))

  for (const note of notes) {
    groups[limits.findIndex(([, from]) => time(note.updated_at) >= from)]!.items.push(note)
  }

  return groups.filter((group) => group.items.length)
}

/**
 * The distinct words of a search, lower-cased.
 */
export function searchWords(query: string): string[] {
  return [...new Set(query.toLowerCase().split(/\s+/).filter(Boolean))]
}

/**
 * Split shown text into plain and matching segments for the search
 * words, case-insensitively; overlapping matches merge.
 */
export function highlight(text: string, query: string): Segment[] {
  const words = searchWords(query)
  const lower = text.toLowerCase()
  const ranges: [number, number][] = []

  for (const word of words) {
    for (let at = lower.indexOf(word); at >= 0; at = lower.indexOf(word, at + word.length)) {
      ranges.push([at, at + word.length])
    }
  }

  if (!ranges.length) {
    return text ? [{ text, hit: false }] : []
  }

  ranges.sort((a, b) => a[0] - b[0])

  const merged: [number, number][] = []

  for (const range of ranges) {
    const last = merged[merged.length - 1]

    if (last && range[0] <= last[1]) {
      last[1] = Math.max(last[1], range[1])
    } else {
      merged.push([...range])
    }
  }

  const segments: Segment[] = []
  let cursor = 0

  for (const [from, to] of merged) {
    if (from > cursor) {
      segments.push({ text: text.slice(cursor, from), hit: false })
    }

    segments.push({ text: text.slice(from, to), hit: true })
    cursor = to
  }

  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), hit: false })
  }

  return segments
}

/**
 * The input for a copy of a note: same body, folder, template and tags,
 * titled "<title> (copy)" within the title limit.
 */
export function duplicateInput(note: Note): NoteInput {
  const suffix = ' (copy)'

  return {
    title:     `${note.title.slice(0, 200 - suffix.length)}${suffix}`,
    body:      note.body,
    folder_id: note.folder_id,
    template:  note.template,
    tag_ids:   [...note.tag_ids],
  }
}

/**
 * The search result line, e.g. "3 notes match 'jwt'".
 */
export function resultLine(count: number, more: boolean, query: string): string {
  const shown = `${count}${more ? '+' : ''}`

  return `${shown} ${count === 1 && !more ? 'note matches' : 'notes match'} “${query.trim()}”`
}
