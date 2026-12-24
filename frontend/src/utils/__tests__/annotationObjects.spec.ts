import { describe, expect, it } from 'vitest'
import type { Annotation, AnnotationEvent } from '@/api/annotationTypes'
import { annotationOf, EMPTY_ANNOTATION, eventTouches, tagIdsFromQuery } from '../annotationObjects'

function annotation(objectId: number, change: Partial<Annotation> = {}): Annotation {
  return {
    id:          objectId * 10,
    object_kind: 'target',
    object_id:   objectId,
    bookmarked:  false,
    note:        null,
    tag_ids:     [],
    actor:       'user',
    created_at:  null,
    updated_at:  null,
    ...change,
  }
}

describe('annotationOf', () => {
  it('reads the object from a batch read', () => {
    const list = [annotation(4, { bookmarked: true, tag_ids: [2, 3], note: 'check IDOR' }), annotation(5)]

    expect(annotationOf(list, 4)).toEqual({ bookmarked: true, tag_ids: [2, 3], note: 'check IDOR' })
  })

  it('gives the empty state when the object has no annotation', () => {
    expect(annotationOf([annotation(5)], 4)).toEqual(EMPTY_ANNOTATION)
  })

  it('does not share the tag list with the response', () => {
    const list = [annotation(4, { tag_ids: [1] })]
    const state = annotationOf(list, 4)

    state.tag_ids.push(9)

    expect(list[0]!.tag_ids).toEqual([1])
  })
})

describe('eventTouches', () => {
  const event: AnnotationEvent = {
    kind:        'finding',
    ids:         [7],
    annotations: [{ object_id: 8, bookmarked: true, tag_ids: [], has_note: false, actor: 'agent', updated_at: null }],
  }

  it('matches the kind and an id in the event', () => {
    expect(eventTouches(event, 'finding', 7)).toBe(true)
    expect(eventTouches(event, 'finding', 8)).toBe(true)
  })

  it('ignores other kinds and objects', () => {
    expect(eventTouches(event, 'target', 7)).toBe(false)
    expect(eventTouches(event, 'finding', 9)).toBe(false)
  })
})

describe('tagIdsFromQuery', () => {
  it('reads one or many tag ids and drops invalid ones', () => {
    expect(tagIdsFromQuery('3')).toEqual([3])
    expect(tagIdsFromQuery(['3', '5', 'x', '-1', '2.5'])).toEqual([3, 5])
    expect(tagIdsFromQuery(undefined)).toEqual([])
    expect(tagIdsFromQuery(null)).toEqual([])
  })
})
