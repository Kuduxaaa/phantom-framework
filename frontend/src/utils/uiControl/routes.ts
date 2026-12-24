/**
 * Where an agent's interface action leads (`docs/agents/ui-control.md`):
 * the route of an object or an allowed page, and the quiet toast that
 * tells the user what the agent did. Pure, so the mapping is tested.
 */

import type { UiAction, UiObjectKind, UiObjectRef } from '@/api/uiControlTypes'
import { objectRoute } from '@/utils/notes/objects'

export interface UiRoute {
  path:  string
  query: Record<string, string>
}

const KIND_NAMES: Record<UiObjectKind, string> = {
  flow:           'request',
  note:           'note',
  finding:        'finding',
  report:         'report',
  report_section: 'report section',
  comparison:     'comparison',
  repeater_tab:   'Repeater tab',
  asset:          'asset',
}

const PAGE_NAMES: Record<string, string> = {
  'proxy/history':      'History',
  'proxy/intercept':    'Intercept',
  'proxy/repeater':     'Repeater',
  'proxy/intruder':     'Intruder',
  'proxy/comparer':     'Comparer',
  'proxy/decoder':      'Decoder',
  'proxy/timeline':     'Timeline',
  'notes':              'Notes',
  'notes/graph':        'the notes graph',
  'findings':           'Findings',
  'reports':            'Reports',
  'targets':            'Targets',
  'assets':             'Assets',
  'recon':              'Recon',
  'browser':            'Browser',
  'team':               'Team',
  'scans':              'Scans',
  'payloads':           'Payloads',
  'agent':              'the Agent page',
  'settings/overview':  'Connections overview',
  'settings/agents':    'External agents',
  'settings/providers': 'Model providers',
  'settings/activity':  'Agent activity',
}

/**
 * The route that shows an object.
 */
export function objectRouteOf(ref: UiObjectRef): UiRoute | null {
  switch (ref.kind) {
    case 'flow':           return objectRoute('flow', ref.id)
    case 'note':           return objectRoute('note', ref.id)
    case 'finding':        return objectRoute('finding', ref.id)
    case 'comparison':     return objectRoute('comparison', ref.id)
    case 'repeater_tab':   return objectRoute('repeater', ref.id)
    case 'asset':          return objectRoute('asset', ref.id)
    case 'report':         return { path: '/reports', query: { report: String(ref.id) } }
    case 'report_section': return ref.report_id ? { path: '/reports', query: { report: String(ref.report_id), section: String(ref.id) } } : null
    default:               return null
  }
}

/**
 * The route of an allowed page, or null for anything else.
 */
export function pageRoute(target: string): UiRoute | null {
  if (!(target in PAGE_NAMES)) {
    return null
  }

  const [module, sub] = target.split('/') as [string, string | undefined]

  if (module === 'proxy') return { path: '/proxy', query: { tool: sub ?? 'history' } }
  if (module === 'settings') return { path: '/settings', query: { section: sub ?? 'overview' } }
  if (target === 'notes/graph') return { path: '/notes', query: { view: 'graph' } }

  return { path: `/${module}`, query: {} }
}

/**
 * The route an action leads to.
 */
export function actionRoute(action: UiAction): UiRoute | null {
  if ((action.action === 'open' || action.action === 'highlight') && action.ref) {
    return objectRouteOf(action.ref)
  }

  if (action.action === 'select' && action.module === 'history') {
    return { path: '/proxy', query: { tool: 'history' } }
  }

  if (action.action === 'navigate' && action.target) {
    return pageRoute(action.target)
  }

  return null
}

/**
 * The toast that says what the agent did.
 */
export function toastText(action: UiAction): string {
  const who = action.agent?.name || 'An agent'
  const object = action.ref ? `${KIND_NAMES[action.ref.kind] ?? action.ref.kind} “${action.ref.label}”` : ''

  if (action.action === 'open') return `${who} opened ${object}`
  if (action.action === 'highlight') return `${who} highlighted text in ${object}`

  if (action.action === 'select') {
    const count = action.refs?.length ?? 0

    return `${who} selected ${count} ${count === 1 ? 'request' : 'requests'} in History`
  }

  return `${who} opened ${PAGE_NAMES[action.target ?? ''] ?? 'a page'}`
}

/**
 * Whether two routes show the same thing.
 */
export function sameRoute(a: UiRoute, path: string, query: Record<string, unknown>): boolean {
  return a.path === path && Object.entries(a.query).every(([key, value]) => query[key] === value)
}
