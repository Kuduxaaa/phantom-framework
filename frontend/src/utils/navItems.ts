/**
 * Items of the sidebar: the research modules, the libraries and Settings, each with its icon, route and "G then key" shortcut.
 * Labels are read in the interface language when shown.
 */

import type { IconName } from '@/components/icons/icon-paths'
import { type MessageKey, t } from '@/i18n'
import type { ViewKey } from '@/types'

/**
 * The overview, with scope and rules; `/` opens the agent.
 */
export const OVERVIEW_PATH = '/overview'

export interface NavItem {
  id:       ViewKey
  icon:     IconName
  label:    string
  path:     string
  shortcut: string
}

/**
 * A rail item whose label follows the interface language.
 */
function item(id: ViewKey, icon: IconName, key: MessageKey, path: string, shortcut: string): NavItem {
  return { id, icon, get label() { return t(key) }, path, shortcut }
}

/**
 * The research itself.
 */
export const WORKSPACE: NavItem[] = [
  item('vaults',     'vault',     'shell.nav.vaults',     OVERVIEW_PATH, 'G V'),
  item('proxy',      'proxy',     'shell.nav.proxy',      '/proxy',      'G P'),
  item('targets',    'target',    'shell.nav.targets',    '/targets',    'G T'),
  item('scans',      'scan',      'shell.nav.scans',      '/scans',      'G S'),
  item('findings',   'bug',       'shell.nav.findings',   '/findings',   'G F'),
  item('assets',     'globe',     'shell.nav.assets',     '/assets',     'G D'),
  item('notes',      'note',      'shell.nav.notes',      '/notes',      'G N'),
  item('files',      'folder',    'shell.nav.files',      '/files',      'G E'),
  item('reports',    'report',    'shell.nav.reports',    '/reports',    'G R'),
  item('workflows',  'workflow',  'shell.nav.workflows',  '/workflows',  'G W'),
]

/**
 * What the research draws on: the signature, skill and payload libraries,
 * and the agent.
 */
export const LIBRARY: NavItem[] = [
  item('signatures', 'signature', 'shell.nav.signatures', '/signatures', 'G I'),
  item('skills',     'skill',     'shell.nav.skills',     '/skills',     'G K'),
  item('payloads',   'payload',   'shell.nav.payloads',   '/payloads',   'G L'),
  item('agent',      'agent',     'shell.nav.agent',      '/agent',      'G A'),
]

export const PRIMARY: NavItem[] = [...WORKSPACE, ...LIBRARY]

export const SETTINGS: NavItem = item('settings', 'settings', 'shell.nav.settings', '/settings', 'G ,')

export interface NavSection {
  key:   'vault' | 'shared'
  items: NavItem[]
}

const pick = (...ids: ViewKey[]): NavItem[] => ids.map((id) => PRIMARY.find((nav) => nav.id === id) as NavItem)

/**
 * The modules always in the sidebar, beside the agent's conversations:
 * captured traffic with its tools, and findings.
 */
export const MAIN: NavItem[] = pick('proxy', 'findings')

/**
 * The modules behind "More": the rest of the research, then the libraries.
 */
export const MORE_SECTIONS: NavSection[] = [
  { key: 'vault',  items: pick('vaults', 'targets', 'scans', 'assets', 'workflows', 'notes', 'files', 'reports') },
  { key: 'shared', items: pick('signatures', 'skills', 'payloads') },
]

/**
 * The module a path belongs to; the overview is the `vaults` view.
 */
export function viewOfPath(path: string): string {
  const segment = path.split('/')[1] ?? ''

  return segment === '' || path.startsWith(OVERVIEW_PATH) ? 'vaults' : segment
}

/**
 * Whether a route's first segment is a library or Settings rather than
 * part of the research.
 */
export function isSharedView(id: string): boolean {
  return id === SETTINGS.id || MORE_SECTIONS.some((section) => section.key === 'shared' && section.items.some((nav) => nav.id === id))
}
