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

/**
 * The scope, a tab of the overview.
 */
export const SCOPE_PATH = `${OVERVIEW_PATH}?tab=scope`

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
  item('workspace',     'workspace',     'shell.nav.overview',   OVERVIEW_PATH, 'G V'),
  item('proxy',      'proxy',     'shell.nav.proxy',      '/proxy',      'G P'),
  item('targets',    'target',    'shell.nav.targets',    '/targets',    'G T'),
  item('scans',      'scan',      'shell.nav.scans',      '/scans',      'G S'),
  item('autopilot',  'cpu',       'shell.nav.autopilot',  '/autopilot',  'G U'),
  item('plans',      'layers',    'shell.nav.plans',      '/plans',      'G M'),
  item('assets',     'globe',     'shell.nav.assets',     '/assets',     'G D'),
  item('recon',      'crosshair', 'shell.nav.recon',      '/recon',      'G C'),
  item('browser',    'browser',   'shell.nav.browser',    '/browser',    'G B'),
  item('notes',      'note',      'shell.nav.notes',      '/notes',      'G N'),
  item('files',      'folder',    'shell.nav.files',      '/files',      'G E'),
  item('reports',    'report',    'shell.nav.reports',    '/reports',    'G R'),
  item('programs',   'briefcase',     'shell.nav.programs',   '/programs',   'G O'),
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

const pick = (...ids: ViewKey[]): NavItem[] => ids.map((id) => PRIMARY.find((nav) => nav.id === id) as NavItem)

/**
 * One tab of a group: the module it opens and its name inside the group.
 */
export interface NavTab {
  id:    ViewKey
  label: string
  path:  string
}

/**
 * Modules shown as one place: one entry behind "More", with a tab for
 * each at the top of the page's list (`PGroupTabs`). Every module keeps
 * its own address and shortcut.
 */
export interface NavGroup {
  id:    'targets' | 'library'
  icon:  IconName
  label: string
  tabs:  [NavTab, ...NavTab[]]
}

function tab(id: ViewKey, key: MessageKey): NavTab {
  return { id, get label() { return t(key) }, path: `/${id}` }
}

const TARGETS: NavGroup = {
  id:   'targets',
  icon: 'target',
  get label() { return t('shell.nav.targets') },
  tabs: [tab('targets', 'shell.group.added'), tab('assets', 'shell.group.discovered'), tab('recon', 'shell.group.recon')],
}

const SHELF: NavGroup = {
  id:   'library',
  icon: 'layers',
  get label() { return t('shell.group.library') },
  tabs: [tab('signatures', 'shell.group.signatures'), tab('skills', 'shell.group.skills'), tab('payloads', 'shell.group.payloads')],
}

export const GROUPS: NavGroup[] = [TARGETS, SHELF]

/**
 * The places always in the sidebar, beside the agent's conversations:
 * the overview, captured traffic with its tools and the targets, which
 * hold their findings.
 */
export const MAIN: (NavItem | NavGroup)[] = [...pick('workspace', 'proxy'), TARGETS]

/**
 * What "More" lists, in order.
 */
export const MORE: (NavItem | NavGroup)[] = [...pick('scans', 'autopilot', 'plans', 'browser', 'programs', 'workflows', 'notes', 'files', 'reports'), SHELF]

/**
 * The group a module belongs to, if any.
 */
export function groupOf(view: string): NavGroup | null {
  return GROUPS.find((group) => group.tabs.some((item) => item.id === view)) ?? null
}

/**
 * Whether an entry of "More" holds the module on screen.
 */
export function holds(entry: NavItem | NavGroup, view: string): boolean {
  return 'tabs' in entry ? entry.tabs.some((item) => item.id === view) : entry.id === view
}

/**
 * An entry's name in the sidebar and in More.
 */
export function labelOf(entry: NavItem | NavGroup): string {
  return entry.id === 'workspace' ? t('shell.channels.overview') : entry.label
}

/**
 * The module a path belongs to; the overview is the `workspace` module.
 */
export function viewOfPath(path: string): string {
  const segment = path.split('/')[1] ?? ''

  return segment === '' || path.startsWith(OVERVIEW_PATH) ? 'workspace' : segment
}
