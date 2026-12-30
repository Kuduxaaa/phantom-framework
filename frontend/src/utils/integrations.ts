/**
 * Slack and Linear in Settings: their names, what each credential must
 * start with, the tone of a state and the next thing a connected service
 * needs before it answers anyone.
 */

import type { Integration, IntegrationKind, IntegrationState } from '@/api/integrationTypes'
import type { MessageKey } from '@/i18n/keys'

export const INTEGRATION_NAMES: Record<IntegrationKind, string> = {
  slack:  'Slack',
  linear: 'Linear',
}

export const INTEGRATION_HOSTS: Record<IntegrationKind, string> = {
  slack:  'slack.com',
  linear: 'api.linear.app',
}

export const SLACK_APPS_URL = 'https://api.slack.com/apps'

export const SLASH_COMMAND = '/phantom'

export const BOT_PREFIX = 'xoxb-'

export const APP_PREFIX = 'xapp-'

export const MIN_SECRET = 10

export type StateTone = 'ok' | 'warn' | 'err' | 'idle'

const TONES: Record<IntegrationState, StateTone> = {
  not_connected: 'idle',
  paused:        'idle',
  needs_places:  'warn',
  needs_model:   'warn',
  connecting:    'warn',
  listening:     'ok',
  error:         'err',
}

/**
 * The tone of the dot beside a state.
 */
export function stateTone(state: IntegrationState): StateTone {
  return TONES[state]
}

/**
 * Whether a pasted secret is long enough and, when a prefix is known,
 * starts with it.
 */
export function secretOk(value: string, prefix = ''): boolean {
  const text = value.trim()

  return text.length >= MIN_SECRET && text.startsWith(prefix)
}

/**
 * Whether to say that a secret does not look right: only once enough was
 * typed to tell.
 */
export function wrongPrefix(value: string, prefix: string): boolean {
  const text = value.trim()

  return text.length >= prefix.length && !text.startsWith(prefix)
}

/**
 * The line that says what a connected service still needs, or null when
 * it listens.
 */
export function nextStep(item: Integration): MessageKey | null {
  switch (item.state) {
    case 'needs_places':
      return item.kind === 'slack' ? 'integrations.next.slackPlaces' : 'integrations.next.linearPlaces'
    case 'needs_model':
      return 'integrations.next.model'
    case 'paused':
      return 'integrations.next.paused'
    case 'connecting':
      return 'integrations.next.connecting'
    case 'error':
      return 'integrations.next.errorLead'
    default:
      return null
  }
}

export const LINEAR_PRIORITIES = [0, 1, 2, 3, 4] as const
