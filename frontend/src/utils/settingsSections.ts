/**
 * The sections of Settings and the tabs of its AI & Agents module, read
 * from `?section=` and `?tab=` so `/settings` keeps opening Privacy and
 * every place has a shareable address.
 *
 * The section keys of the earlier Connections pages (`overview`,
 * `agents`, `tokens`, `permissions`, `activity`, `providers`, `remote`)
 * still resolve: each lands on the tab that now holds it, and
 * `?section=tokens&new=1` opens the Add flow at the Bridge step.
 */

import type { IconName } from '@/components/icons/icon-paths'
import { t } from '@/i18n'

export type SettingsSection = 'privacy' | 'appearance' | 'diagnostics' | 'plugins' | 'webhooks' | 'scans' | 'environments' | 'ai'

export type AiTab = 'overview' | 'connections' | 'access' | 'activity'

export type AddStart = 'choose' | 'standard' | 'bridge'

export interface SectionEntry {
  key:   SettingsSection
  label: string
  sub:   string
  icon:  IconName
  group: 'General' | 'AI'
}

export interface SettingsPlace {
  section: SettingsSection
  tab:     AiTab
  add:     AddStart | null
}

export const SECTIONS: SectionEntry[] = [
  { key: 'privacy',    get label() { return t('settings.sections.privacy') },    get sub() { return t('settings.sections.privacySub') },    icon: 'lock',  group: 'General' },
  { key: 'appearance', get label() { return t('settings.sections.appearance') }, get sub() { return t('settings.sections.appearanceSub') }, icon: 'sun',   group: 'General' },
  { key: 'diagnostics', get label() { return t('settings.sections.diagnostics') }, get sub() { return t('settings.sections.diagnosticsSub') }, icon: 'cpu', group: 'General' },
  { key: 'plugins',    get label() { return t('settings.sections.plugins') },    get sub() { return t('settings.sections.pluginsSub') },    icon: 'plug',  group: 'General' },
  { key: 'webhooks',   get label() { return t('settings.sections.webhooks') },   get sub() { return t('settings.sections.webhooksSub') },   icon: 'external', group: 'General' },
  { key: 'scans',      get label() { return t('settings.sections.scans') },      get sub() { return t('settings.sections.scansSub') },      icon: 'scan',  group: 'General' },
  { key: 'environments', get label() { return t('settings.sections.environments') }, get sub() { return t('settings.sections.environmentsSub') }, icon: 'layers', group: 'General' },
  { key: 'ai',         get label() { return t('settings.sections.ai') },         get sub() { return t('settings.sections.aiSub') },         icon: 'agent', group: 'AI' },
]

export const AI_TABS: { id: AiTab; label: string; icon: IconName }[] = [
  { id: 'overview',    get label() { return t('settings.aiTabs.overview') },    icon: 'graph' },
  { id: 'connections', get label() { return t('settings.aiTabs.connections') }, icon: 'plug' },
  { id: 'access',      get label() { return t('settings.aiTabs.access') },      icon: 'key' },
  { id: 'activity',    get label() { return t('settings.aiTabs.activity') },    icon: 'clock' },
]

const LEGACY: Record<string, { tab: AiTab; add?: AddStart }> = {
  overview:    { tab: 'overview' },
  remote:      { tab: 'overview' },
  agents:      { tab: 'connections' },
  providers:   { tab: 'connections', add: 'standard' },
  tokens:      { tab: 'access', add: 'bridge' },
  permissions: { tab: 'access' },
  activity:    { tab: 'activity' },
}

/**
 * Where a query points: the section, the AI tab and whether the Add
 * flow should open (and at which step). Privacy for anything unknown.
 */
export function placeOf(query: Record<string, unknown>): SettingsPlace {
  const section = String(query.section ?? '')
  const wantsNew = query.new === '1'
  const legacy = LEGACY[section]

  if (legacy) {
    return { section: 'ai', tab: legacy.tab, add: wantsNew ? legacy.add ?? 'choose' : null }
  }

  if (section === 'ai') {
    const tab = AI_TABS.find((item) => item.id === query.tab)?.id ?? 'overview'
    const add = ['choose', 'standard', 'bridge'].includes(String(query.new)) ? (query.new as AddStart) : wantsNew ? 'choose' : null

    return { section: 'ai', tab, add }
  }

  if (section === 'appearance' || section === 'diagnostics' || section === 'plugins' || section === 'webhooks' || section === 'scans' || section === 'environments') {
    return { section, tab: 'overview', add: null }
  }

  return { section: 'privacy', tab: 'overview', add: null }
}

/**
 * The query of a place, without the one-shot Add flag.
 */
export function queryOf(section: SettingsSection, tab: AiTab = 'overview'): Record<string, string> {
  if (section === 'privacy') {
    return {}
  }

  return tab === 'overview' ? { section } : { section, tab }
}

/**
 * Whether a query uses a key of the earlier Connections pages, so the
 * address can be rewritten to the current one.
 */
export function isLegacy(query: Record<string, unknown>): boolean {
  return String(query.section ?? '') in LEGACY
}
