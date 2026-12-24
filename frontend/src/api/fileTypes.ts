/**
 * Shapes of the workspace files API (`docs/files/index.md`).
 *
 * A file is a research object in one workspace: identity, folder (the tree
 * Notes uses), type read from its bytes, checksum, revisions, provenance,
 * bookmark and tags. Markdown files of at most 1 MiB are research notes
 * (`note_id`).
 */

export type FileKind = 'markdown' | 'text' | 'image' | 'pdf' | 'archive' | 'executable' | 'binary'

export type FileState = 'active' | 'archived' | 'trashed'

export type FileSort = 'name' | 'updated' | 'created' | 'size' | 'kind'

export interface ResearchFile {
  id:               number
  folder_id:        number | null
  note_id:          number | null
  name:             string
  extension:        string
  mime:             string
  kind:             FileKind
  size:             number
  sha256:           string
  revision:         number
  version:          number
  flags:            string[]
  quarantined:      boolean
  editable:         boolean
  state:            FileState
  source:           string
  origin:           string | null
  pinned:           boolean
  tag_ids:          number[]
  actor:            string
  agent_id:         number | null
  creator:          string
  creator_agent_id: number | null
  archived_at:      string | null
  trashed_at:       string | null
  created_at:       string | null
  updated_at:       string | null
}

export interface FilePage {
  items:  ResearchFile[]
  total:  number
  offset: number
  limit:  number
}

export interface FileQuery {
  folder_id?:   number
  recursive?:   boolean
  unfiled?:     boolean
  state?:       FileState | 'all'
  kind?:        FileKind[]
  tag?:         number[]
  pinned?:      boolean
  quarantined?: boolean
  actor?:       'user' | 'agent'
  search?:      string
  sort?:        FileSort
  order?:       'asc' | 'desc'
  offset?:      number
  limit?:       number
}

export interface FileCreate {
  name?:      string
  path?:      string
  folder_id?: number | null
  text?:      string
  pinned?:    boolean
  tag_ids?:   number[]
}

export interface FileUpdate {
  name?:      string
  folder_id?: number | null
  pinned?:    boolean
  tag_ids?:   number[]
}

export interface FileText {
  id:          number
  name:        string
  mime:        string
  version:     number
  revision:    number
  note_id:     number | null
  text:        string
  offset:      number
  length:      number
  total_chars: number
  truncated:   boolean
}

export interface FilePreview {
  id:        number
  kind:      FileKind
  mime:      string
  size:      number
  encoding:  'utf-8' | 'base64'
  text:      string | null
  data:      string | null
  offset:    number
  length:    number
  truncated: boolean
}

export interface FileRevision {
  id:            number
  file_id:       number
  number:        number
  size:          number
  sha256:        string | null
  mime:          string
  message:       string | null
  actor:         string
  agent_id:      number | null
  current:       boolean
  note_revision: boolean
  created_at:    string
}

export interface FileVerify {
  id:       number
  expected: string
  actual:   string
  ok:       boolean
}

export interface FileBrief {
  id:        number
  name:      string
  folder_id: number | null
  size:      number
  kind:      FileKind
}

export interface FileLimits {
  max_file_bytes: number
  workspace_quota:    number
  revisions_kept: number
  revision_bytes: number
  max_text_bytes: number
  max_note_bytes: number
}

export interface FileStats {
  files:          number
  bytes:          number
  archived:       number
  archived_bytes: number
  trashed:        number
  trashed_bytes:  number
  note_backed:    number
  quarantined:    number
  revisions:      number
  revision_bytes: number
  stored_bytes:   number
  quota_left:     number
  largest:        FileBrief[]
  limits:         FileLimits
}

export type AttachmentKind = 'finding' | 'report'

/**
 * A file attached to a finding or report as evidence: what it was when
 * attached (pinned revision, name, size, SHA-256) and how it is now.
 */
export interface FileAttachment {
  id:           number
  file_id:      number | null
  kind:         AttachmentKind
  object_id:    number
  object_label: string | null
  revision:     number | null
  name:         string
  size:         number
  sha256:       string
  mime:         string
  note:         string | null
  actor:        'user' | 'agent'
  agent_id:     number | null
  created_at:   string
  updated_at:   string
  file_exists:  boolean
  file_name:    string | null
  file_state:   FileState | null
  changed:      boolean
  app_version?: string | null
}

export interface AttachmentCreate {
  file_id:   number
  kind:      AttachmentKind
  object_id: number
  note?:     string | null
}

export interface AttachmentUpdate {
  note?:  string | null
  repin?: boolean
}
