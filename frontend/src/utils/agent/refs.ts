/**
 * Research references in conversations: Bridge references
 * (`{kind, id}`, `docs/agents/bridge-routes.md#objects`) and the
 * `[[kind:id]]` mentions the composer writes, mapped to the note link
 * kinds so a chip opens its object in its own module.
 */

import type { BridgeRef, BridgeRefKind } from '@/api/bridgeTypes'
import type { NoteLinkKind } from '@/api/notesTypes'
import { type MessageKey, t } from '@/i18n'
import { codeRanges } from '@/utils/notes/links'

export const MAX_REFS = 50

const MENTION = /\[\[([a-z_]+):([A-Za-z0-9_-]{1,64})(?:\|([^\]\n]{1,200}))?\]\]/g

const TO_NOTE: Partial<Record<BridgeRefKind, NoteLinkKind>> = {
  flow:               'flow',
  finding:            'finding',
  target:             'target',
  note:               'note',
  scan:               'scan',
  payload_collection: 'payloads',
  attack:             'attack',
  repeater:           'repeater',
  repeater_tab:       'repeater',
  comparison:         'comparison',
  asset:              'asset',
  file:               'file',
}

const FROM_NOTE: Record<string, BridgeRefKind> = {
  payloads: 'payload_collection',
  repeater: 'repeater_tab',
}

const LABELS: Partial<Record<BridgeRefKind, MessageKey>> = {
  flow:               'agent.kinds.flow',
  finding:            'agent.kinds.finding',
  target:             'agent.kinds.target',
  note:               'agent.kinds.note',
  scan:               'agent.kinds.scan',
  payload_collection: 'agent.kinds.payloadCollection',
  attack:             'agent.kinds.attack',
  repeater:           'agent.kinds.repeater',
  repeater_tab:       'agent.kinds.repeaterTab',
  comparison:         'agent.kinds.comparison',
  asset:              'agent.kinds.asset',
  report:             'agent.kinds.report',
  report_section:     'agent.kinds.reportSection',
  file:               'agent.kinds.file',
  ws_session:         'agent.kinds.wsSession',
  ws_frame:           'agent.kinds.wsFrame',
  task:               'agent.kinds.task',
  workspace:              'agent.kinds.workspace',
  skill:              'agent.kinds.skill',
}

const KINDS = new Set<string>([...Object.keys(LABELS), 'note_folder', 'repeater_send', 'tag', 'view', 'conversation', 'message'])

/**
 * A reference in the composer. `uploaded` marks a file the user put into
 * the conversation from the computer: doing that is the choice to share it.
 */
export interface AttachedRef extends BridgeRef {
  label?:    string
  uploaded?: boolean
}

/**
 * A stable key of a reference.
 */
export function refKey(ref: BridgeRef): string {
  return `${ref.kind}:${ref.id}`
}

/**
 * The note link kind of a reference, when its module opens it the way
 * a note link does.
 */
export function noteKind(ref: BridgeRef): NoteLinkKind | null {
  return TO_NOTE[ref.kind] ?? null
}

/**
 * The Bridge kind of a mention kind (`payloads` and `repeater` are the
 * note names of collections and Repeater tabs).
 */
export function bridgeKind(kind: string): BridgeRefKind | null {
  const mapped = FROM_NOTE[kind] ?? kind

  return KINDS.has(mapped) ? (mapped as BridgeRefKind) : null
}

/**
 * Human name of a reference kind.
 */
export function kindName(kind: BridgeRefKind): string {
  const key = LABELS[kind]

  return key ? t(key) : kind.replace(/_/g, ' ')
}

/**
 * The text of a chip: its label when known, else kind and id.
 */
export function refLabel(ref: AttachedRef): string {
  return ref.label?.trim() || t('agent.refs.number', { kind: kindName(ref.kind), id: ref.id })
}

/**
 * References without duplicates, at most `limit` (the Bridge keeps 50
 * per message).
 */
export function dedupeRefs<T extends BridgeRef>(refs: T[], limit = MAX_REFS): T[] {
  const seen = new Set<string>()
  const result: T[] = []

  for (const ref of refs) {
    const key = refKey(ref)

    if (!seen.has(key) && result.length < limit) {
      seen.add(key)
      result.push(ref)
    }
  }

  return result
}

/**
 * The `[[kind:id]]` mentions in a text, outside code, as references.
 */
export function mentionedRefs(text: string): AttachedRef[] {
  const code = codeRanges(text)
  const refs: AttachedRef[] = []

  for (const match of text.matchAll(MENTION)) {
    const start = match.index ?? 0
    const kind = bridgeKind(match[1]!)

    if (!kind || code.some(([from, to]) => start >= from && start < to)) {
      continue
    }

    const id = /^\d+$/.test(match[2]!) ? Number(match[2]) : match[2]!

    refs.push({ kind, id, ...(match[3] ? { label: match[3] } : {}) })
  }

  return refs
}

/**
 * A text with its `[[kind:id|label]]` mentions turned into plain words:
 * the label when the mention carries one, otherwise the kind's name. For
 * places that show text without chips, such as a screen-reader
 * announcement, so the raw markup never leaks.
 */
export function plainMentions(text: string): string {
  return text.replace(MENTION, (whole, kind, _id, label) => {
    if (label) {
      return label
    }

    const bridge = bridgeKind(kind)

    return bridge ? kindName(bridge) : whole
  })
}

/**
 * What a message sends as references: the attached chips, then the
 * mentions in its text, bare (labels stay in the interface).
 */
export function messageRefs(attached: AttachedRef[], text: string): BridgeRef[] {
  return dedupeRefs([...attached, ...mentionedRefs(text)]).map(({ kind, id, revision_id }) => (revision_id ? { kind, id, revision_id } : { kind, id }))
}
