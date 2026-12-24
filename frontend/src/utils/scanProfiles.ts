/**
 * The ready-made ways to scan. A profile only fills in the settings of the
 * form, which can still be changed; settings that fit no profile are the
 * user's own.
 */

import type { Severity } from '@/api/types'

export type ScanProfileId = 'full' | 'quick' | 'crawl'

export interface ScanSettings {
  engines:    string[]
  severities: Severity[]
  tags:       string
  depth:      string
  maxPages:   string
  access:     boolean
}

export interface ScanProfile extends ScanSettings {
  id:    ScanProfileId
  title: string
  text:  string
}

export const SCAN_PROFILES: ScanProfile[] = [
  {
    id: 'full', title: 'Full', text: 'Every signature on every input, then access control across your accounts.',
    engines: ['crawler', 'signature'], severities: [], tags: '', depth: '3', maxPages: '100', access: true,
  },
  {
    id: 'quick', title: 'Quick', text: 'Fewer pages and only critical and high signatures. Good for a first look.',
    engines: ['crawler', 'signature'], severities: ['critical', 'high'], tags: '', depth: '2', maxPages: '25', access: false,
  },
  {
    id: 'crawl', title: 'Crawl only', text: 'Maps pages, forms and parameters. Sends no test payloads.',
    engines: ['crawler'], severities: [], tags: '', depth: '3', maxPages: '100', access: false,
  },
]

const same = (left: string[], right: string[]): boolean => left.length === right.length && left.every((item) => right.includes(item))

/**
 * The profile the settings amount to, or null for the user's own mix.
 */
export function profileOf(settings: ScanSettings): ScanProfileId | null {
  return SCAN_PROFILES.find((profile) =>
    same(profile.engines, settings.engines)
    && (!settings.engines.includes('signature') || (same(profile.severities, settings.severities) && profile.tags === settings.tags.trim()))
    && profile.depth === settings.depth
    && profile.maxPages === settings.maxPages
    && profile.access === settings.access)?.id ?? null
}
