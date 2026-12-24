/**
 * The research of a scan as the page shows it: hypotheses under the ones
 * they came from, and what is being done right now.
 */

import type { Hypothesis, HypothesisState, ResearchStep, ScanResearch } from '@/api/researchTypes'

export interface HypothesisRow {
  item:  Hypothesis
  level: number
}

const MAX_LEVEL = 4

/**
 * The hypotheses in the order they grew: each right after the one that
 * led to it, one step further in.
 */
export function hypothesisRows(items: Hypothesis[]): HypothesisRow[] {
  const known = new Set(items.map((item) => item.id))
  const under = new Map<number | null, Hypothesis[]>()

  for (const item of items) {
    const cause = item.causes.find((entry) => entry.hypothesis_id < item.id && known.has(entry.hypothesis_id))
    const parent = cause?.hypothesis_id ?? null

    under.set(parent, [...(under.get(parent) ?? []), item])
  }

  const walk = (parent: number | null, level: number): HypothesisRow[] =>
    (under.get(parent) ?? []).flatMap((item) => [{ item, level: Math.min(level, MAX_LEVEL) }, ...walk(item.id, level + 1)])

  return walk(null, 0)
}

/**
 * The state to name: one still open once the scan is over was not tested.
 */
export function shownState(item: Hypothesis, live: boolean): HypothesisState | 'untested' {
  return !live && (item.state === 'open' || item.state === 'needs_input') ? 'untested' : item.state
}

/**
 * What the user, and the agent for them, told the research, oldest first.
 */
export const toldResearch = (research: ScanResearch): ResearchStep[] => research.steps.filter((step) => (step.kind === 'note' || step.kind === 'relay') && step.hypothesis_id === null)

export const stepsOf = (research: ScanResearch, id: number): ResearchStep[] => research.steps.filter((step) => step.hypothesis_id === id)

/**
 * What the model wrote, with its `[[flow:12]]` marks as plain `#12`.
 */
export const plainRefs = (text: string): string => text.replace(/\[\[[a-z_]+:([^\]|\n]+)(?:\|([^\]\n]+))?\]\]/g, (_mark, id: string, name?: string) => name ?? `#${id}`)

/**
 * The hypothesis in hand and the last thing done for it.
 */
export function doingNow(research: ScanResearch): { item: Hypothesis | null; step: ResearchStep | null } | null {
  if (!research.live) {
    return null
  }

  const item = research.hypotheses.find((entry) => entry.state === 'testing' || entry.state === 'checking') ?? null
  const done = item ? stepsOf(research, item.id) : research.steps.filter((step) => step.kind === 'look')

  return { item, step: done[done.length - 1] ?? null }
}
