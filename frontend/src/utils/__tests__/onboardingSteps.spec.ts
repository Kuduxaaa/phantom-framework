/**
 * The onboarding's step rules: order, what the primary action is and when it may run, and which
 * key presses continue or go back.
 */

import { describe, expect, it } from 'vitest'
import {
  type FlowFacts, type KeyFacts, STEPS,
  canGoBack, canRunPrimary, enterContinues, escapeGoesBack, nextStep, previousStep, primaryAction,
} from '../setup/steps'

const facts = (overrides: Partial<FlowFacts> = {}): FlowFacts => ({
  agentStage: 'pick',
  modelReady: false,
  tokenValid: false,
  busy:       false,
  ...overrides,
})

const key = (overrides: Partial<KeyFacts> = {}): KeyFacts => ({
  key:       'Enter',
  tag:       'DIV',
  role:      null,
  editable:  false,
  modified:  false,
  composing: false,
  handled:   false,
  ...overrides,
})

describe('step order', () => {
  it('runs look, agent', () => {
    expect(STEPS).toEqual(['look', 'agent'])
  })

  it('moves forward and back without leaving the list', () => {
    expect(nextStep('look')).toBe('agent')
    expect(nextStep('agent')).toBe('agent')
    expect(previousStep('agent')).toBe('look')
    expect(previousStep('look')).toBeNull()
  })
})

describe('primary action', () => {
  it('continues on the look step', () => {
    expect(primaryAction('look', facts())).toBe('continue')
  })

  it('connects a model once it is ready, or opens the app without one', () => {
    expect(primaryAction('agent', facts())).toBe('later')
    expect(primaryAction('agent', facts({ agentStage: 'model' }))).toBe('connect')
    expect(canRunPrimary('agent', facts({ agentStage: 'model' }))).toBe(false)
    expect(canRunPrimary('agent', facts({ agentStage: 'model', modelReady: true }))).toBe(true)
    expect(primaryAction('agent', facts({ agentStage: 'connected' }))).toBe('open')
  })

  it('creates a token for an external agent, then opens the app', () => {
    expect(primaryAction('agent', facts({ agentStage: 'clients' }))).toBe('later')
    expect(primaryAction('agent', facts({ agentStage: 'token' }))).toBe('createToken')
    expect(canRunPrimary('agent', facts({ agentStage: 'token' }))).toBe(false)
    expect(canRunPrimary('agent', facts({ agentStage: 'token', tokenValid: true }))).toBe(true)
    expect(primaryAction('agent', facts({ agentStage: 'issued' }))).toBe('open')
  })

  it('runs nothing while a save is in flight', () => {
    expect(canRunPrimary('look', facts({ busy: true }))).toBe(false)
    expect(canRunPrimary('agent', facts({ busy: true }))).toBe(false)
  })
})

describe('back', () => {
  it('is offered after the first step and never while saving', () => {
    expect(canGoBack('look', facts())).toBe(false)
    expect(canGoBack('agent', facts())).toBe(true)
    expect(canGoBack('agent', facts({ busy: true }))).toBe(false)
  })
})

describe('keys', () => {
  it('continues on Enter unless focus handles Enter itself', () => {
    expect(enterContinues(key())).toBe(true)
    expect(enterContinues(key({ tag: 'INPUT' }))).toBe(true)

    for (const tag of ['TEXTAREA', 'BUTTON', 'A', 'SELECT']) {
      expect(enterContinues(key({ tag }))).toBe(false)
    }

    expect(enterContinues(key({ role: 'listbox' }))).toBe(false)
    expect(enterContinues(key({ editable: true }))).toBe(false)
    expect(enterContinues(key({ modified: true }))).toBe(false)
    expect(enterContinues(key({ composing: true }))).toBe(false)
    expect(enterContinues(key({ handled: true }))).toBe(false)
    expect(enterContinues(key({ key: 'Escape' }))).toBe(false)
  })

  it('goes back on Escape where that is safe', () => {
    const escape = key({ key: 'Escape' })

    expect(escapeGoesBack(escape, 'agent', facts())).toBe(true)
    expect(escapeGoesBack(escape, 'look', facts())).toBe(false)
    expect(escapeGoesBack(escape, 'agent', facts({ busy: true }))).toBe(false)
    expect(escapeGoesBack({ ...escape, tag: 'INPUT' }, 'agent', facts())).toBe(false)
    expect(escapeGoesBack({ ...escape, role: 'menu' }, 'agent', facts())).toBe(false)
    expect(escapeGoesBack({ ...escape, handled: true }, 'agent', facts())).toBe(false)
  })
})
