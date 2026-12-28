/**
 * The three ways to scan. Only Full researches, so only Full needs a
 * model. A profile only fills in the settings of the
 * form, which can still be changed; settings that fit no profile are the
 * user's own.
 */

import type { Severity } from '@/api/types'

export type ScanProfileId = 'full' | 'standard' | 'quick'

export interface ScanSettings {
  engines:    string[]
  severities: Severity[]
  tags:       string
  depth:      string
  maxPages:   string
  access:     boolean
  requests:   string
  minutes:    string
  tokens:     string
}

export interface ScanProfile extends ScanSettings {
  id: ScanProfileId
}

const ENGINES = ['crawler', 'reflection', 'headers', 'injection', 'nosqli', 'redirect', 'traversal', 'ssti', 'cmdi', 'phpi', 'xpathi', 'xxe', 'ssrf', 'signature']

export const SCAN_PROFILES: ScanProfile[] = [
  { id: 'full',     engines: [...ENGINES, 'research'], severities: [], tags: '', depth: '5', maxPages: '500', access: true, requests: '600', minutes: '120', tokens: '3000000' },
  { id: 'standard', engines: ENGINES, severities: [], tags: '', depth: '3', maxPages: '100', access: true, requests: '200', minutes: '45', tokens: '1000000' },
  { id: 'quick',    engines: ENGINES, severities: ['critical', 'high'], tags: '', depth: '2', maxPages: '25', access: false, requests: '60', minutes: '15', tokens: '300000' },
]

export const DEFAULT_PROFILE: ScanProfile = SCAN_PROFILES[1]!

const same = (left: string[], right: string[]): boolean => left.length === right.length && left.every((item) => right.includes(item))

/**
 * The profile the settings amount to, or null for the user's own mix.
 */
export function profileOf(settings: ScanSettings): ScanProfileId | null {
  return SCAN_PROFILES.find((profile) =>
    same(profile.engines, settings.engines)
    && same(profile.severities, settings.severities)
    && profile.tags === settings.tags.trim()
    && profile.depth === settings.depth
    && profile.maxPages === settings.maxPages
    && profile.access === settings.access
    && profile.requests === settings.requests
    && profile.minutes === settings.minutes
    && profile.tokens === settings.tokens)?.id ?? null
}
