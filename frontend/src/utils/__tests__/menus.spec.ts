import { describe, expect, it } from 'vitest'
import type { FileAttachment, ResearchFile } from '@/api/fileTypes'
import type { Target } from '@/types'
import { attachedToMenu, attachmentMenu } from '../menus/attachment'
import { fileMenu } from '../menus/file'
import { targetMenu } from '../menus/target'
import { grouped, menuIds, noteRef } from '../menus/types'
import { isMenuKey } from '../menuKey'

function target(over: Partial<Target> = {}): Target {
  return { id: 4, identifier: 'api.example.org', status: 'ACTIVE', is_wildcard: false, ...over } as Target
}

describe('menu helpers', () => {
  it('writes note references', () => {
    expect(noteRef('finding', 12)).toBe('[[finding:12]]')
  })

  it('separates groups and drops hidden items and empty groups', () => {
    const items = grouped<string>([{ id: 'a', label: 'A' }, false], [null], [{ id: 'b', label: 'B' }, { id: 'c', label: 'C' }])

    expect(items.map((item) => [item.id, Boolean(item.separated)])).toEqual([['a', false], ['b', true], ['c', false]])
  })

  it('lists ids through submenus', () => {
    expect(menuIds([{ id: 'a', label: 'A', children: [{ id: 'b', label: 'B' }] }, { id: 'c', label: 'C' }])).toEqual(['a', 'b', 'c'])
  })

  it('recognises the keys that open a context menu', () => {
    const key = (init: { key: string; shiftKey?: boolean }) => ({ shiftKey: false, ...init }) as KeyboardEvent

    expect(isMenuKey(key({ key: 'F10', shiftKey: true }))).toBe(true)
    expect(isMenuKey(key({ key: 'ContextMenu' }))).toBe(true)
    expect(isMenuKey(key({ key: 'F10' }))).toBe(false)
  })
})

describe('target menu', () => {
  it('offers re-scan and the browser only when they apply', () => {
    expect(menuIds(targetMenu(target(), { scanned: false, openable: false }))).toEqual(['open', 'scan', 'copy', 'link', 'attach', 'archive', 'delete'])
    expect(menuIds(targetMenu(target(), { scanned: true, openable: true }))).toContain('rescan')
    expect(menuIds(targetMenu(target(), { scanned: true, openable: true }))).toContain('browse')
  })

  it('restores an archived target and confirms deletion in the row', () => {
    const items = targetMenu(target({ status: 'ARCHIVED' }), { scanned: false, openable: false })

    expect(menuIds(items)).toContain('restore')
    expect(items.at(-1)).toMatchObject({ id: 'delete', danger: true, handoff: true })
  })
})

describe('attachmentMenu', () => {
  const base: FileAttachment = {
    id: 1, file_id: 4, kind: 'finding', object_id: 2, object_label: 'XSS', revision: 1, name: 'dump.txt', size: 3,
    sha256: 'a'.repeat(64), mime: 'text/plain', note: null, actor: 'user', agent_id: null, created_at: '', updated_at: '',
    file_exists: true, file_name: 'dump.txt', file_state: 'active', changed: false,
  }

  it('offers re-pinning only when the file changed', () => {
    expect(menuIds(attachmentMenu(base))).toEqual(['open', 'download', 'note', 'copyHash', 'detach'])
    expect(menuIds(attachmentMenu({ ...base, changed: true }))).toContain('repin')
  })

  it('keeps what still works for a deleted file and a locked object', () => {
    expect(menuIds(attachmentMenu({ ...base, file_id: null, file_exists: false }))).toEqual(['note', 'copyHash', 'detach'])
    expect(menuIds(attachmentMenu(base, false))).toEqual(['open', 'download', 'copyHash'])
  })

  it('opens the object from a file and re-pins only a changed file', () => {
    expect(menuIds(attachedToMenu(base))).toEqual(['object', 'copyHash', 'detach'])
    expect(menuIds(attachedToMenu({ ...base, changed: true }))).toEqual(['object', 'repin', 'copyHash', 'detach'])
    expect(menuIds(attachedToMenu({ ...base, changed: true }, false))).toEqual(['object', 'copyHash'])
  })
})

describe('fileMenu', () => {
  const file: ResearchFile = {
    id: 4, folder_id: null, note_id: null, name: 'dump.txt', extension: 'txt', mime: 'text/plain', kind: 'text', size: 3,
    sha256: 'a'.repeat(64), revision: 1, version: 1, flags: [], quarantined: false, editable: true, state: 'active', source: 'upload',
    origin: null, pinned: false, tag_ids: [], actor: 'user', agent_id: null, creator: 'user', creator_agent_id: null,
    archived_at: null, trashed_at: null, created_at: null, updated_at: null,
  }

  it('offers a redacted copy of text files only', () => {
    expect(menuIds(fileMenu({ ...file, kind: 'text' }))).toContain('redact')
    expect(menuIds(fileMenu({ ...file, kind: 'image' }))).not.toContain('redact')
  })

  it('attaches a live file as evidence, never one in the trash', () => {
    expect(menuIds(fileMenu(file))).toContain('evidence')
    expect(menuIds(fileMenu({ ...file, state: 'trashed' }))).toEqual(['restore', 'purge'])
  })
})
