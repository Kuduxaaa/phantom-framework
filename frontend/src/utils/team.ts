/**
 * Words and pictures of the agent team.
 */

import type { Duty, TeamClaim, TeamRunSummary, TeamStatus, TeamStep } from '@/api/teamTypes'
import type { IconName } from '@/components/icons/icon-paths'

export const DUTIES: { value: Duty; label: string; text: string; access: ('read' | 'test')[] }[] = [
  { value: 'coordinator', label: 'Coordinator', text: 'Splits the goal and hands out the work. Never touches the target.', access: ['read'] },
  { value: 'researcher',  label: 'Researcher',  text: 'Digs into one task and brings back claims with proof.', access: ['read', 'test'] },
  { value: 'verifier',    label: 'Verifier',    text: 'Gets a claim without the story behind it, and tries to break it.', access: ['read', 'test'] },
  { value: 'reporter',    label: 'Reporter',    text: 'Writes up what survived. Sends nothing.', access: ['read'] },
]

export const AGENT_ICONS: IconName[] = ['agent', 'graph', 'search', 'shield', 'report', 'bug', 'key', 'lock', 'globe', 'browser', 'crosshair', 'eye', 'cpu', 'layers', 'payload', 'decoder', 'command', 'star']

export const PHASES: { id: TeamRunSummary['phase']; label: string }[] = [
  { id: 'plan', label: 'Plan' },
  { id: 'research', label: 'Research' },
  { id: 'verify', label: 'Check' },
  { id: 'report', label: 'Report' },
]

export const VERDICTS: Record<TeamClaim['state'], string> = {
  open:         'Not checked yet',
  confirmed:    'Holds up',
  refuted:      'Did not hold up',
  inconclusive: 'Not proven',
}

const STATUS: Record<TeamStatus, string> = {
  waiting:   'Up next',
  running:   'Working',
  completed: 'Done',
  stopped:   'Stopped',
  failed:    'Hit a wall',
}

/**
 * How far a phase is: behind the run, the one it is in, or ahead.
 */
export function phaseState(run: TeamRunSummary, phase: TeamRunSummary['phase']): 'done' | 'now' | 'ahead' {
  const order = ['plan', 'research', 'verify', 'report', 'done']
  const at = order.indexOf(run.phase)
  const place = order.indexOf(phase)

  return place < at ? 'done' : place === at && run.status === 'running' ? 'now' : 'ahead'
}

export function stepLine(step: TeamStep, label: (name: string) => string): string {
  return step.status === 'running' && step.doing ? label(step.doing) : STATUS[step.status]
}

export function runLine(run: TeamRunSummary): string {
  if (run.status === 'running') {
    return PHASES.find((phase) => phase.id === run.phase)?.label ?? 'Working'
  }

  return run.status === 'completed' ? (run.confirmed ? `${run.confirmed} confirmed` : 'Nothing confirmed') : STATUS[run.status]
}

/**
 * 1234567 as "1.2M".
 */
export function tokenCount(value: number): string {
  return value >= 1_000_000 ? `${(value / 1_000_000).toFixed(1)}M` : value >= 1000 ? `${Math.round(value / 1000)}K` : String(value)
}
