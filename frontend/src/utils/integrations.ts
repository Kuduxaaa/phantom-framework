/**
 * Slack and Linear in Settings: their names, what each credential must
 * start with, the tone of a state, the next thing a connected service
 * needs before it answers anyone, and what to do about each reason it
 * stopped working.
 */

import type { Integration, IntegrationErrorCode, IntegrationKind, IntegrationState } from '@/api/integrationTypes'
import type { MessageKey } from '@/i18n/keys'

export const INTEGRATION_NAMES: Record<IntegrationKind, string> = {
  slack:  'Slack',
  linear: 'Linear',
}

export const INTEGRATION_HOSTS: Record<IntegrationKind, string> = {
  slack:  'slack.com',
  linear: 'api.linear.app',
}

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
    default:
      return null
  }
}

const ADVICE: Record<IntegrationErrorCode, MessageKey> = {
  token_rejected: 'integrations.errors.tokenText',
  missing_scope:  'integrations.errors.scopeText',
  network:        'integrations.errors.networkText',
  rate_limited:   'integrations.errors.rateText',
  other:          'integrations.errors.otherText',
}

/**
 * What the user can do about an error; an unknown reason reads as any
 * other.
 */
export function errorAdvice(code: IntegrationErrorCode | null | undefined): MessageKey {
  return ADVICE[code ?? 'other'] ?? ADVICE.other
}

/**
 * The words beside the state dot: the reason, for the two errors only
 * the user can settle.
 */
export function stateLabel(item: Integration): MessageKey {
  if (item.state === 'error' && (item.error_code === 'token_rejected' || item.error_code === 'missing_scope')) {
    return `integrations.errors.${item.error_code}`
  }

  return `integrations.state.${item.state}`
}

export const LINEAR_PRIORITIES = [0, 1, 2, 3, 4] as const
