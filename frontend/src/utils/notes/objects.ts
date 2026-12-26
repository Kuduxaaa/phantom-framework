/**
 * Where a note reference leads in the interface, and how references and
 * revisions are summarised.
 */

import type { NoteLinkKind } from '@/api/notesTypes'
import { diffLines } from '@/utils/diff'
import { LINK_KINDS } from './links'

/**
 * How the open note is shown: the writer, writer and preview side by
 * side, or the preview alone.
 */
export type NoteMode = 'live' | 'source' | 'read'

export interface ObjectRoute {
  path:  string
  query: Record<string, string>
}

/**
 * The page that shows a referenced object. Stores that need to select the
 * object (findings, payloads, attacks, Repeater tabs,
 * comparisons) are
 * told by the caller; this only answers where to go.
 */
export function objectRoute(kind: NoteLinkKind, id: number): ObjectRoute {
  switch (kind) {
    case 'flow':     return { path: '/proxy', query: { tool: 'history', flow: String(id) } }
    case 'attack':   return { path: '/proxy', query: { tool: 'intruder' } }
    case 'repeater': return { path: '/proxy', query: { tool: 'repeater' } }
    case 'comparison': return { path: '/proxy', query: { tool: 'comparer' } }
    case 'target':   return { path: `/targets/${id}`, query: {} }
    case 'finding':  return { path: '/targets', query: { finding: String(id) } }
    case 'scan':     return { path: `/scans/${id}`, query: {} }
    case 'payloads': return { path: '/payloads', query: {} }
    case 'note':     return { path: '/notes', query: { note: String(id) } }
    case 'asset':    return { path: '/assets', query: {} }
    case 'file':     return { path: '/files', query: { file: String(id) } }
  }
}

/**
 * Human name of a reference kind.
 */
export function kindLabel(kind: NoteLinkKind): string {
  return LINK_KINDS.find((item) => item.kind === kind)?.label ?? kind
}

export interface RevisionDiffSummary {
  added:   number
  removed: number
  same:    boolean
}

/**
 * How a revision differs from the current text, in changed lines.
 */
export function revisionDiff(revision: string, current: string): RevisionDiffSummary {
  const result = diffLines(revision, current, { ignoreWhitespace: false })
  const added = result.added + result.changed
  const removed = result.removed + result.changed

  return { added, removed, same: added === 0 && removed === 0 }
}
