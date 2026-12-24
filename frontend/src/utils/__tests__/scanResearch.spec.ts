import { describe, expect, it } from 'vitest'
import type { Hypothesis, ScanResearch } from '@/api/researchTypes'
import { doingNow, hypothesisRows, toldResearch, shownState } from '../scanResearch'

const idea = (id: number, state = 'open', from: number[] = []) => ({ id, state, causes: from.map((cause) => ({ hypothesis_id: cause, relation: 'follows' })) }) as unknown as Hypothesis

const research = (hypotheses: Hypothesis[], steps: object[] = [], live = true) => ({ live, hypotheses, steps }) as unknown as ScanResearch

describe('hypothesisRows', () => {
  it('puts each hypothesis under the one that led to it', () => {
    const rows = hypothesisRows([idea(1), idea(2), idea(3, 'open', [1]), idea(4, 'open', [3, 2])])

    expect(rows.map(({ item, level }) => [item.id, level])).toEqual([[1, 0], [3, 1], [4, 2], [2, 0]])
  })

  it('keeps every hypothesis, also with a cause that is gone or cannot be', () => {
    expect(hypothesisRows([idea(1, 'open', [1]), idea(2, 'open', [9]), idea(3, 'open', [4]), idea(4)])).toHaveLength(4)
  })
})

describe('the state of the research', () => {
  it('calls what was left over untested once the scan is over', () => {
    expect(shownState(idea(1), true)).toBe('open')
    expect(shownState(idea(1), false)).toBe('untested')
    expect(shownState(idea(1, 'confirmed'), false)).toBe('confirmed')
  })

  it('says what is done now, and why', () => {
    const steps = [{ hypothesis_id: null, kind: 'look', why: 'Read the shop' }, { hypothesis_id: 2, kind: 'send', why: 'First' }, { hypothesis_id: 2, kind: 'send', why: 'Second' }]

    expect(doingNow(research([idea(1), idea(2, 'testing')], steps))).toMatchObject({ item: { id: 2 }, step: { why: 'Second' } })
    expect(doingNow(research([], steps))).toMatchObject({ item: null, step: { why: 'Read the shop' } })
    expect(doingNow(research([idea(2, 'testing')], steps, false))).toBeNull()
  })
})

it('gathers what the user and the agent said', () => {
  const steps = [{ hypothesis_id: null, kind: 'look', why: 'Read' }, { hypothesis_id: null, kind: 'note', why: 'Focus on auth' }, { hypothesis_id: null, kind: 'relay', why: 'Sessions first' }, { hypothesis_id: 3, kind: 'note', why: 'nope' }]

  expect(toldResearch(research([], steps)).map((step) => step.why)).toEqual(['Focus on auth', 'Sessions first'])
})
