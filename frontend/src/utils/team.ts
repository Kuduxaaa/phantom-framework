/**
 * Words and pictures of the user's agents.
 */

import type { Duty } from '@/api/teamTypes'
import type { IconName } from '@/components/icons/icon-paths'

export const DUTIES: { value: Duty; label: string; text: string }[] = [
  { value: 'researcher', label: 'Researcher', text: 'Looks into one question and comes back with proof.' },
  { value: 'verifier',   label: 'Verifier',   text: 'Takes a claim and tries to break it.' },
]

export const AGENT_ICONS: IconName[] = ['agent', 'graph', 'search', 'shield', 'report', 'bug', 'key', 'lock', 'globe', 'browser', 'crosshair', 'eye', 'cpu', 'layers', 'payload', 'decoder', 'command', 'star']
