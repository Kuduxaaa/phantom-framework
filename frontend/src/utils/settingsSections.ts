/**
 * The sections of Settings and the tabs of its AI & Agents module, read
 * from `?section=` and `?tab=` so every place has a shareable address.
 * `/settings` alone opens the connections of AI & Agents.
 *
 * The section keys of the earlier Connections pages (`overview`,
 * `agents`, `tokens`, `permissions`, `activity`, `providers`, `remote`)
 * still resolve: each lands on the tab that now holds it, and
 * `?section=tokens&new=1` opens the Add flow at the Bridge step.
 */

import type { IconName } from '@/components/icons/icon-paths'
import { t } from '@/i18n'

export type SettingsSection = 'privacy' | 'appearance' | 'diagnostics' | 'plugins' | 'webhooks' | 'scans' | 'environments' | 'programs' | 'proxy' | 'cves' | 'ai'

export type AiTab = 'connections' | 'agents' | 'access' | 'activity'

export type AddStart = 'choose' | 'standard' | 'bridge'

export type SettingsGroup = 'general' | 'advanced'

export interface SectionEntry {
  key:   SettingsSection
  label: string
  sub:   string
  icon:  IconName
  group: SettingsGroup
}

export interface SettingsPlace {
  section: SettingsSection
  tab:     AiTab
  add:     AddStart | null
}

export const SECTIONS: SectionEntry[] = [
  { key: 'ai',           get label() { return t('settings.sections.ai') }, get sub() { return t('settings.sections.aiSub') }, icon: 'agent', group: 'general' },
  { key: 'privacy',      get label() { return t('settings.sections.privacy') }, get sub() { return t('settings.sections.privacySub') }, icon: 'lock', group: 'general' },
  { key: 'appearance',   get label() { return t('settings.sections.appearance') }, get sub() { return t('settings.sections.appearanceSub') }, icon: 'sun', group: 'general' },
  { key: 'programs',     get label() { return t('settings.sections.programs') }, get sub() { return t('settings.sections.programsSub') }, icon: 'briefcase', group: 'general' },
  { key: 'proxy',        get label() { return t('settings.sections.proxy') }, get sub() { return t('settings.sections.proxySub') }, icon: 'proxy', group: 'general' },
  { key: 'scans',        get label() { return t('settings.sections.scans') }, get sub() { return t('settings.sections.scansSub') }, icon: 'scan', group: 'advanced' },
  { key: 'cves',         get label() { return t('settings.sections.cves') }, get sub() { return t('settings.sections.cvesSub') }, icon: 'shield', group: 'advanced' },
  { key: 'webhooks',     get label() { return t('settings.sections.webhooks') }, get sub() { return t('settings.sections.webhooksSub') }, icon: 'external', group: 'advanced' },
  { key: 'plugins',      get label() { return t('settings.sections.plugins') }, get sub() { return t('settings.sections.pluginsSub') }, icon: 'plug', group: 'advanced' },
  { key: 'environments', get label() { return t('settings.sections.environments') }, get sub() { return t('settings.sections.environmentsSub') }, icon: 'layers', group: 'advanced' },
  { key: 'diagnostics',  get label() { return t('settings.sections.diagnostics') }, get sub() { return t('settings.sections.diagnosticsSub') }, icon: 'cpu', group: 'advanced' },
]

export const AI_TABS: { id: AiTab; label: string; icon: IconName }[] = [
  { id: 'connections', get label() { return t('settings.aiTabs.connections') }, icon: 'plug' },
  { id: 'agents',      get label() { return t('settings.aiTabs.agents') },      icon: 'graph' },
  { id: 'access',      get label() { return t('settings.aiTabs.access') },      icon: 'key' },
  { id: 'activity',    get label() { return t('settings.aiTabs.activity') },    icon: 'clock' },
]

const LEGACY: Record<string, { tab: AiTab; add?: AddStart }> = {
  overview:    { tab: 'connections' },
  remote:      { tab: 'connections' },
  agents:      { tab: 'connections' },
  providers:   { tab: 'connections', add: 'standard' },
  tokens:      { tab: 'access', add: 'bridge' },
  permissions: { tab: 'access' },
  activity:    { tab: 'activity' },
}

/**
 * Where a query points: the section, the AI tab and whether the Add
 * flow should open (and at which step). AI & Agents for anything unknown.
 */
export function placeOf(query: Record<string, unknown>): SettingsPlace {
  const section = String(query.section ?? '')
  const wantsNew = query.new === '1'
  const legacy = LEGACY[section]

  if (legacy) {
    return { section: 'ai', tab: legacy.tab, add: wantsNew ? legacy.add ?? 'choose' : null }
  }

  const known = SECTIONS.find((item) => item.key === section)?.key ?? 'ai'

  if (known !== 'ai') {
    return { section: known, tab: 'connections', add: null }
  }

  const tab = AI_TABS.find((item) => item.id === query.tab)?.id ?? 'connections'
  const add = ['choose', 'standard', 'bridge'].includes(String(query.new)) ? (query.new as AddStart) : wantsNew ? 'choose' : null

  return { section: 'ai', tab, add }
}

/**
 * The query of a place, without the one-shot Add flag.
 */
export function queryOf(section: SettingsSection, tab: AiTab = 'connections'): Record<string, string> {
  return tab === 'connections' ? { section } : { section, tab }
}

/**
 * Whether a query uses a key of the earlier Connections pages, so the
 * address can be rewritten to the current one.
 */
export function isLegacy(query: Record<string, unknown>): boolean {
  return String(query.section ?? '') in LEGACY
}
