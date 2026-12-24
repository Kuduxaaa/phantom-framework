/**
 * Shapes of the research annotation API: tags, annotations (bookmark,
 * note, tags on one object) and saved views. See `docs/guides/annotations.md`.
 */

export type TagColor = 'gray' | 'red' | 'orange' | 'amber' | 'green' | 'teal' | 'blue' | 'violet' | 'pink'

export type AnnotationKind = 'flow' | 'target' | 'finding' | 'asset'

export interface Tag {
  id:         number
  name:       string
  color:      TagColor
  count:      number
  created_at: string
  updated_at: string | null
}

export interface TagInput {
  name?:  string
  color?: TagColor
}

export interface Annotation {
  id:          number | null
  object_kind: AnnotationKind
  object_id:   number
  bookmarked:  boolean
  note:        string | null
  tag_ids:     number[]
  actor:       'user' | 'agent' | null
  created_at:  string | null
  updated_at:  string | null
}

export interface AnnotationInput {
  bookmarked?: boolean | null
  note?:       string | null
  tag_ids?:    number[] | null
}

export interface AnnotationBatchInput {
  kind:            AnnotationKind
  ids:             number[]
  bookmarked?:     boolean
  add_tag_ids?:    number[]
  remove_tag_ids?: number[]
}

export interface AnnotationBatchResult {
  kind:        AnnotationKind
  affected:    number
  annotations: Annotation[]
}

export interface HistoryViewQuery {
  v:               1
  methods?:        string[]
  status_classes?: number[]
  hosts?:          string[]
  in_scope?:       boolean | null
  search?:         string | null
  tag_ids?:        number[]
  bookmarked?:     boolean | null
}

export interface SavedView {
  id:         number
  module:     'history'
  name:       string
  query:      HistoryViewQuery
  columns:    unknown
  pinned:     boolean
  created_at: string
  updated_at: string | null
}

export interface SavedViewInput {
  module?:  'history'
  name?:    string
  query?:   HistoryViewQuery
  columns?: unknown
  pinned?:  boolean
}

export interface AnnotationEventItem {
  object_id:  number
  bookmarked: boolean
  tag_ids:    number[]
  has_note:   boolean
  actor:      'user' | 'agent' | null
  updated_at: string | null
}

export interface AnnotationEvent {
  kind:        AnnotationKind
  ids:         number[]
  annotations: AnnotationEventItem[]
}
