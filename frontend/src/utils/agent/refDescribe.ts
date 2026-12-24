/**
 * What a reference chip says about its object: the kind's icon and a
 * short description from what Phantom already holds ("GET
 * chatgpt.com/backend-api/…" for a request, the title of a note or
 * finding, a target's identifier). Nothing is fetched for it; without
 * a description the chip names the kind and number.
 */

import type { BridgeRefKind } from '@/api/bridgeTypes'
import type { IconName } from '@/components/icons/icon-paths'
import type { AttachedRef } from './refs'

export interface RefFlow {
  id:     number
  method: string
  host:   string
  path:   string
}

export interface RefTitled {
  id:    number
  title: string
}

export interface RefTarget {
  id:         number
  identifier: string
}

export interface RefSources {
  flows:    RefFlow[]
  notes:    RefTitled[]
  findings: RefTitled[]
  targets:  RefTarget[]
}

const ICONS: Partial<Record<BridgeRefKind, IconName>> = {
  flow:               'proxy',
  finding:            'finding',
  target:             'target',
  note:               'note',
  note_folder:        'folder',
  file:               'file',
  scan:               'scan',
  payload_collection: 'payload',
  attack:             'crosshair',
  repeater:           'send',
  repeater_tab:       'send',
  repeater_send:      'send',
  comparison:         'layers',
  asset:              'globe',
  report:             'report',
  report_section:     'report',
  ws_session:         'plug',
  ws_frame:           'plug',
  task:               'clock',
  workspace:              'workspace',
  tag:                'tag',
  conversation:       'comment',
  message:            'comment',
  skill:              'skill',
}

/**
 * The icon of a reference kind.
 */
export function refIcon(kind: BridgeRefKind): IconName {
  return ICONS[kind] ?? 'dot'
}

/**
 * A request in a few words: method, host and the first path segment,
 * with an ellipsis when the path goes deeper.
 */
export function flowSummary(flow: RefFlow): string {
  const parts = flow.path.split('?')[0]!.split('/').filter(Boolean)
  const path = parts.length > 1 ? `/${parts[0]}/…` : parts.length ? `/${parts[0]}` : ''

  return `${flow.method.toUpperCase()} ${flow.host}${path}`
}

/**
 * The description of a reference: its own label when it carries one,
 * else what the sources know about the object, else null.
 *
 * Args:
 *   ref: The reference, with the label the composer gave it, if any.
 *   sources: Objects already loaded in this window.
 */
export function describeRef(ref: AttachedRef, sources: RefSources): string | null {
  const label = ref.label?.trim()

  if (label) {
    return label
  }

  const id = Number(ref.id)

  switch (ref.kind) {
    case 'flow': {
      const flow = sources.flows.find((item) => item.id === id)

      return flow ? flowSummary(flow) : null
    }
    case 'note':
      return sources.notes.find((item) => item.id === id)?.title.trim() || null
    case 'finding':
      return sources.findings.find((item) => item.id === id)?.title.trim() || null
    case 'target':
      return sources.targets.find((item) => item.id === id)?.identifier || null
    default:
      return null
  }
}
