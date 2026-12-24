/**
 * What a conversation rests on: the references its replies cite, checked
 * against the workspace, and the references the user attached, folded into
 * one ledger for the evidence panel (`PAgentEvidencePanel`).
 *
 * Each object appears once, with how many replies cite it; cited objects
 * that do not exist in the workspace come first, so unsupported claims are
 * the first thing the user sees.
 */

import type { Message } from '@/api/bridgeTypes'
import type { NoteLink } from '@/api/notesTypes'

export interface LedgerEntry {
  key:      string
  kind:     string
  id:       number | string
  label:    string
  exists:   boolean | null
  cited:    number
  attached: boolean
}

/**
 * Complete text replies of agents and models, the ones the evidence
 * check reads.
 */
export function repliesOf(messages: Message[]): Message[] {
  return messages.filter((message) => message.sender.kind !== 'user' && message.type === 'text' && !message.streaming && message.content.includes('[['))
}

/**
 * The ledger from each reply's checked links and the attached refs.
 */
export function ledger(checked: NoteLink[][], messages: Message[]): LedgerEntry[] {
  const entries = new Map<string, LedgerEntry>()

  for (const links of checked) {
    for (const link of new Map(links.map((item) => [`${item.kind}:${item.id}`, item])).values()) {
      const key = `${link.kind}:${link.id}`
      const known = entries.get(key)

      entries.set(key, known
        ? { ...known, cited: known.cited + 1 }
        : { key, kind: link.kind, id: link.id, label: link.label, exists: link.exists, cited: 1, attached: false })
    }
  }

  for (const message of messages) {
    if (message.sender.kind !== 'user') {
      continue
    }

    for (const ref of message.refs ?? []) {
      const key = `${ref.kind}:${ref.id}`
      const known = entries.get(key)

      entries.set(key, known
        ? { ...known, attached: true }
        : { key, kind: ref.kind, id: ref.id, label: `${ref.kind} ${ref.id}`, exists: null, cited: 0, attached: true })
    }
  }

  const rank = (entry: LedgerEntry) => (entry.exists === false ? 0 : entry.cited ? 1 : 2)

  return [...entries.values()].sort((a, b) => rank(a) - rank(b) || b.cited - a.cited || a.key.localeCompare(b.key))
}
