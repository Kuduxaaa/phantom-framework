import { describe, expect, it } from 'vitest'
import { contentUrl, fromBase64, hexRows, kindIcon, utcDate, viewerFor } from '@/utils/files/kinds'
import { placeQuery } from '@/utils/files/places'
import { isLinkKind, parseRefs } from '@/utils/notes/links'
import { kindLabel, objectRoute } from '@/utils/notes/objects'

describe('viewerFor', () => {
  it('opens text kinds as text and quarantined files only as bytes', () => {
    expect(viewerFor({ kind: 'markdown', mime: 'text/markdown', quarantined: false })).toBe('markdown')
    expect(viewerFor({ kind: 'text', mime: 'application/json', quarantined: false })).toBe('text')
    expect(viewerFor({ kind: 'text', mime: 'text/plain', quarantined: true })).toBe('hex')
    expect(viewerFor({ kind: 'executable', mime: 'application/x-elf', quarantined: true })).toBe('hex')
  })

  it('shows safe image types and PDF in place, never SVG', () => {
    expect(viewerFor({ kind: 'image', mime: 'image/png', quarantined: false })).toBe('image')
    expect(viewerFor({ kind: 'image', mime: 'image/svg+xml', quarantined: false })).toBe('hex')
    expect(viewerFor({ kind: 'pdf', mime: 'application/pdf', quarantined: false })).toBe('pdf')
    expect(viewerFor({ kind: 'archive', mime: 'application/zip', quarantined: false })).toBe('hex')
  })
})

describe('file helpers', () => {
  it('builds content URLs and icons', () => {
    expect(contentUrl(9)).toBe('/api/v1/files/9/content')
    expect(contentUrl(9, true)).toBe('/api/v1/files/9/content?inline=true')
    expect(kindIcon('image')).toBe('image')
  })

  it('renders hex rows with offsets and printable characters', () => {
    const rows = hexRows(fromBase64(btoa('Hello\u0000World, 16+ bytes!')), 32)

    expect(rows).toHaveLength(2)
    expect(rows[0]).toMatchObject({ offset: '00000020', ascii: 'Hello.World, 16+' })
    expect(rows[0]!.hex.startsWith('48 65 6c 6c 6f 00')).toBe(true)
  })

  it('reads zone-less timestamps as UTC', () => {
    expect(utcDate('2026-01-02T03:04:05').toISOString()).toBe('2026-01-02T03:04:05.000Z')
    expect(utcDate('2026-01-02T03:04:05+00:00').toISOString()).toBe('2026-01-02T03:04:05.000Z')
  })
})

describe('placeQuery', () => {
  it('asks for what each place shows', () => {
    expect(placeQuery('all', ' ', 'name', 'asc')).toMatchObject({ sort: 'name', order: 'asc', search: undefined })
    expect(placeQuery('pinned', '', 'name', 'asc')).toMatchObject({ pinned: true })
    expect(placeQuery('recent', '', 'name', 'asc')).toMatchObject({ sort: 'updated', order: 'desc', limit: 50 })
    expect(placeQuery('unfiled', '', 'name', 'asc')).toMatchObject({ unfiled: true })
    expect(placeQuery('trash', 'log', 'size', 'desc')).toMatchObject({ state: 'trashed', search: 'log', sort: 'size' })
    expect(placeQuery(7, '', 'name', 'asc')).toMatchObject({ folder_id: 7 })
  })
})

describe('file references in notes', () => {
  it('parses [[file:id]] and leads to the Files page', () => {
    const refs = parseRefs('see [[file:12|dump]] and `[[file:3]]`')

    expect(isLinkKind('file')).toBe(true)
    expect(refs.map((ref) => [ref.kind, ref.id, ref.alias])).toEqual([['file', 12, 'dump']])
    expect(objectRoute('file', 12)).toEqual({ path: '/files', query: { file: '12' } })
    expect(kindLabel('file')).toBe('File')
  })
})
