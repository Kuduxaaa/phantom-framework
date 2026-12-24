/**
 * Research notes as the backend returns them (`docs/guides/notes.md`).
 */

export type NoteTemplateName = 'journal' | 'hypothesis' | 'checklist' | 'timeline' | 'finding'

export type NoteLinkKind = 'flow' | 'target' | 'finding' | 'scan' | 'asset' | 'note' | 'payloads' | 'attack' | 'repeater' | 'comparison' | 'file'

export interface NoteLink {
  kind:   NoteLinkKind
  id:     number
  label:  string
  exists: boolean
  alias:  string | null
}

export interface NoteRef {
  id:          number
  title:       string
  archived_at: string | null
}

export interface NoteSummary {
  id:          number
  folder_id:   number | null
  title:       string
  excerpt:     string
  pinned:      boolean
  template:    NoteTemplateName | null
  actor:       string
  tag_ids:     number[]
  size:        number
  tasks_total: number
  tasks_done:  number
  link_count:  number
  created_at:  string | null
  updated_at:  string | null
  archived_at: string | null
}

export interface Note extends NoteSummary {
  body:           string
  links:          NoteLink[]
  backlinks:      NoteRef[]
  revision_count: number
  /** The Markdown file this note is in the workspace's file workspace. */
  file_id?:        number | null
}

export interface NotePage {
  items:       NoteSummary[]
  next_cursor: string | null
}

export interface NoteInput {
  title?:     string
  body?:      string
  folder_id?: number | null
  pinned?:    boolean
  template?:  NoteTemplateName | null
  tag_ids?:   number[] | null
  base_updated_at?:  string | null
  resolve_conflict?: boolean
}

export interface NoteListQuery {
  folder_id?:  number
  recursive?:  boolean
  unfiled?:    boolean
  tag?:        number[]
  pinned?:     boolean
  template?:   NoteTemplateName
  open_tasks?: boolean
  actor?:      'user' | 'agent'
  search?:     string
  archived?:   boolean
  cursor?:     string
  limit?:      number
}

export interface NoteTemplate {
  name:        NoteTemplateName
  title:       string
  description: string
  body:        string
}

export interface NoteFolder {
  id:         number
  parent_id:  number | null
  name:       string
  note_count: number
  created_at: string | null
  updated_at: string | null
}

export interface NoteFolderInput {
  name?:      string
  parent_id?: number | null
}

export interface NoteRevisionSummary {
  id:         number
  note_id:    number
  title:      string
  size:       number
  actor:      string
  created_at: string
  updated_at: string
}

export interface NoteRevision extends NoteRevisionSummary {
  body: string
}

export interface NoteBacklinks {
  object: NoteLink
  notes:  NoteSummary[]
}

export interface NoteGraphNode {
  key:    string
  kind:   NoteLinkKind
  id:     number
  label:  string
  exists: boolean
}

export interface NoteGraphEdge {
  source: string
  target: string
}

export interface NoteGraph {
  nodes:     NoteGraphNode[]
  edges:     NoteGraphEdge[]
  truncated: boolean
}
