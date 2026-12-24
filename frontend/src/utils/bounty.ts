/**
 * Words for what a bounty platform says, kept apart so nothing reads as
 * permission it is not, and what each platform asks for to connect.
 */

import type { AccountStatus, BountyProgram, BountyProvider } from '@/api/bountyTypes'

export const PLATFORMS: { value: BountyProvider; label: string; username: string; token: string; where: string }[] = [
  { value: 'hackerone', label: 'HackerOne', username: 'API username', token: 'API token', where: 'HackerOne settings, under API Token.' },
  { value: 'bugcrowd', label: 'Bugcrowd', username: 'Token username', token: 'Token password', where: 'Bugcrowd settings, under API credentials. Read access is enough.' },
]

export const platformLabel = (value: string): string => PLATFORMS.find((item) => item.value === value)?.label ?? 'Private engagement'

export const ACCOUNT_STATUS: Record<AccountStatus, string> = {
  connected:     'Connected',
  auth_failed:   'Token refused',
  forbidden:     'Access denied',
  unavailable:   'Unreachable',
  unknown:       'Not checked',
  token_expired: 'Token expired',
  token_revoked: 'Token revoked',
  api_disabled:  'API disabled for the account',
  unverified:    'Identity not verified',
  no_scope:      'Token lacks a permission',
}

/**
 * A program in one line: rewards, who can see it, and whether it takes
 * reports, each left out when the platform does not say.
 */
export function programLine(program: Pick<BountyProgram, 'offers_bounties' | 'visibility' | 'submissions'>): string {
  return [
    program.offers_bounties === null ? null : program.offers_bounties ? 'Pays bounties' : 'No bounty',
    program.visibility === 'private' || program.visibility === 'invited' ? 'Private' : null,
    program.submissions === 'paused' ? 'Paused' : program.submissions === 'closed' ? 'Closed' : null,
  ].filter(Boolean).join(' · ')
}
