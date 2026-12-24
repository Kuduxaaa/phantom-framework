/**
 * The "Sees:" line of the agent panel: what the published workspace
 * context tells an agent, in a few words ("History · request #812 · 3
 * selected · filter host=api.example.com").
 */

import type { WorkspaceContext } from '@/api/bridgeTypes'
import { type MessageKey, t, tn } from '@/i18n'
import { kindName } from './refs'

const PAGE_LABELS: Record<string, MessageKey> = {
  'proxy/history':    'agent.pages.history',
  'proxy/intercept':  'agent.pages.intercept',
  'proxy/repeater':   'agent.pages.repeater',
  'proxy/intruder':   'agent.pages.intruder',
  'proxy/comparer':   'agent.pages.comparer',
  'proxy/decoder':    'agent.pages.decoder',
  'proxy/websockets': 'agent.pages.websockets',
  'proxy/timeline':   'agent.pages.timeline',
  'proxy/settings':   'agent.pages.proxySettings',
  'proxy/rules':      'agent.pages.rules',
  workspace:          'agent.pages.workspace',
  targets:            'agent.pages.targets',
  findings:           'agent.pages.findings',
  assets:             'agent.pages.assets',
  scans:              'agent.pages.scans',
  signatures:         'agent.pages.signatures',
  skills:             'agent.pages.skills',
  payloads:           'agent.pages.payloads',
  files:              'agent.pages.files',
  workflows:          'agent.pages.workflows',
  notes:              'agent.pages.notes',
  reports:            'agent.pages.reports',
  settings:           'agent.pages.settings',
  agent:              'agent.pages.agent',
  tags:               'agent.pages.tags',
}

/**
 * Name of the page a context describes.
 */
export function pageLabel(context: WorkspaceContext): string {
  const page = context.page ?? ''

  const key = PAGE_LABELS[page] ?? PAGE_LABELS[context.module ?? '']

  return key ? t(key) : page.split('/').pop() || 'Phantom'
}

function shorten(value: string, limit = 32): string {
  return value.length > limit ? `${value.slice(0, limit - 1)}…` : value
}

/**
 * The pieces of the "Sees" line, most important first.
 */
export function contextPieces(context: WorkspaceContext): string[] {
  const pieces = [pageLabel(context)]
  const open = context.open?.[0]

  if (open) {
    pieces.push(t('agent.context.open', { kind: kindName(open.kind).toLowerCase(), id: open.id }))
  }

  const selected = context.selection?.refs.length ?? 0

  if (selected > 1 || (selected === 1 && context.selection?.refs[0]?.id !== open?.id)) {
    pieces.push(tn('agent.context.selected', selected))
  }

  if (context.selection?.text) {
    pieces.push(tn('agent.context.characters', context.selection.text.text.length))
  }

  const filters = Object.entries(context.filters ?? {}).filter(([, value]) => value !== null && value !== '' && !(Array.isArray(value) && !value.length))

  for (const [key, value] of filters.slice(0, 2)) {
    pieces.push(t('agent.context.filter', { key, value: shorten(Array.isArray(value) ? value.join(',') : String(value)) }))
  }

  if (filters.length > 2) {
    pieces.push(tn('agent.context.moreFilters', filters.length - 2))
  }

  if (!open && context.visible?.items.length) {
    pieces.push(tn('agent.context.rows', context.visible.total ?? context.visible.items.length))
  }

  return pieces
}

/**
 * Whether the context names only the Agent page itself, with nothing
 * open, selected or filtered: a "Sees Agent" line would say nothing.
 */
export function seesOnlyAgent(context: WorkspaceContext): boolean {
  const pieces = contextPieces(context)

  return pieces.length === 1 && pieces[0] === t('agent.pages.agent')
}
