import { describe, expect, it } from 'vitest'
import type { NodeSpec, WorkflowStep } from '@/api/workflowTypes'
import { canConnect, freshId, insertStep, moveStep, sources, stepSentence, triggerLabel, withoutStep } from '@/utils/workflowGraph'

const base = { description: '', params: {}, writes: false, risk: 'safe' as const, attended: false }

const NODES: Record<string, NodeSpec> = {
  'findings.select':    { ...base, kind: 'findings.select', title: 'Select', category: 'ingest', inputs: [], outputs: [{ name: 'findings', type: 'findings' }] },
  'findings.minimum':   { ...base, kind: 'findings.minimum', title: 'Keep severe', category: 'classify', inputs: [{ name: 'findings', type: 'findings' }], outputs: [{ name: 'findings', type: 'findings' }] },
  'findings.summarize': { ...base, kind: 'findings.summarize', title: 'Summarize', category: 'analyze', inputs: [{ name: 'findings', type: 'findings' }], outputs: [{ name: 'count', type: 'count' }, { name: 'text', type: 'text' }] },
  notify:               { ...base, kind: 'notify', title: 'Notify', category: 'notify', inputs: [{ name: 'text', type: 'text', optional: true }], outputs: [] },
}

const STEPS: WorkflowStep[] = [
  { id: 'select', kind: 'findings.select' },
  { id: 'summarize', kind: 'findings.summarize', inputs: { findings: 'select.findings' } },
  { id: 'notify', kind: 'notify', inputs: { text: 'summarize.text' } },
]

describe('workflow graph', () => {
  it('connects only earlier outputs of the same type', () => {
    expect(canConnect(STEPS, NODES, 'select', 'findings', 'summarize', 'findings')).toBe(true)
    expect(canConnect(STEPS, NODES, 'summarize', 'count', 'notify', 'text')).toBe(false)
    expect(canConnect(STEPS, NODES, 'notify', 'text', 'summarize', 'findings')).toBe(false)
    expect(sources(STEPS, NODES, 'notify', 'text')).toEqual([{ value: 'summarize.text', label: '2. Summarize' }])
  })

  it('connects a new step and passes its result on', () => {
    const { steps, id } = insertStep(STEPS, NODES, 'findings.minimum', 1)

    expect(steps.map((step) => step.id)).toEqual(['select', id, 'summarize', 'notify'])
    expect(steps[1]!.inputs).toEqual({ findings: 'select.findings' })
    expect(steps[2]!.inputs).toEqual({ findings: `${id}.findings` })
    expect(steps[3]!.inputs).toEqual({ text: 'summarize.text' })
  })

  it('reconnects what read from a removed step', () => {
    const { steps, id } = insertStep(STEPS, NODES, 'findings.minimum', 1)

    expect(withoutStep(steps, NODES, id).map((step) => step.inputs ?? {})).toEqual([{}, { findings: 'select.findings' }, { text: 'summarize.text' }])
    expect(withoutStep(STEPS, NODES, 'summarize').at(-1)!.inputs).toEqual({})
  })

  it('leaves an input empty when the user emptied it', () => {
    const steps = [STEPS[0]!, STEPS[1]!, { id: 'notify', kind: 'notify', inputs: {} }, { id: 'other', kind: 'notify' }]

    expect(withoutStep(steps, NODES, 'other').at(-1)!.inputs).toEqual({})
  })

  it('moves a step and drops an input that would point forward', () => {
    const moved = moveStep(STEPS, NODES, 'select', 2)

    expect(moved.map((step) => step.id)).toEqual(['summarize', 'notify', 'select'])
    expect(moved[0]!.inputs).toEqual({})
    expect(moved[1]!.inputs).toEqual({ text: 'summarize.text' })
    expect(moveStep(STEPS, NODES, 'select', 0)).toBe(STEPS)
  })

  it('names new steps and says what steps and triggers do', () => {
    expect(freshId(STEPS, 'findings.select')).toBe('select2')
    expect(stepSentence({ id: 'a', kind: 'findings.select', params: { severities: ['high', 'critical'], statuses: ['wont_fix'] } })).toBe('Take the wont fix, high and critical findings')
    expect(stepSentence({ id: 'a', kind: 'findings.minimum' })).toBe('Keep only medium and above')
    expect(triggerLabel({ kind: 'schedule', every_minutes: 1440 })).toBe('Every day')
    expect(triggerLabel({ kind: 'event', event: 'scan.completed' })).toBe('When a scan finishes')
  })
})
