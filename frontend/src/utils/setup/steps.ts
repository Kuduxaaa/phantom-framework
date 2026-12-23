/**
 * The steps of the first-run onboarding and what the footer may do on
 * each: how it looks, what will be tested, and the model that works in
 * it. After the last one the app opens.
 *
 * The target is required on a workstation without one, and optional when
 * research already exists or in a development preview. The agent step is
 * always optional: a model Phantom calls itself, or an external agent
 * with a token, whose plaintext stays in memory for the rest of the flow
 * so moving back never loses it. Enter runs the primary action unless
 * focus is on something that handles Enter itself; Escape goes one step
 * back unless that would interrupt a save, the key belongs to an open
 * menu or focus is in a text field.
 */

import type { WelcomeMode } from './guard'

export type StepKey = 'look' | 'vault' | 'agent'

export const STEPS: readonly StepKey[] = ['look', 'vault', 'agent']

/**
 * Where the agent step stands: choosing a provider, its key and model, a
 * working model; or the external clients, the token form, its token.
 */
export type AgentStage = 'pick' | 'model' | 'connected' | 'clients' | 'token' | 'issued'

export type PrimaryAction = 'continue' | 'createVault' | 'skipVault' | 'later' | 'connect' | 'createToken' | 'open'

export interface FlowFacts {
  vaultRequired: boolean
  vaultCreated:  boolean
  vaultDraft:    boolean
  vaultValid:    boolean
  agentStage:    AgentStage
  modelReady:    boolean
  tokenValid:    boolean
  busy:          boolean
}

export interface KeyFacts {
  key:       string
  tag:       string
  role:      string | null
  editable:  boolean
  modified:  boolean
  composing: boolean
  handled:   boolean
}

const OWN_ENTER = ['TEXTAREA', 'BUTTON', 'A', 'SELECT']

const OWN_KEYS = ['combobox', 'listbox', 'menu', 'menuitem', 'option', 'dialog']

const TYPING = ['INPUT', 'TEXTAREA']

/**
 * Whether this flow must create a vault before going on.
 */
export function vaultRequired(mode: WelcomeMode, vaults: number): boolean {
  return mode !== 'preview' && vaults === 0
}

/**
 * The position of a step, from 0.
 */
export function stepIndex(step: StepKey): number {
  return STEPS.indexOf(step)
}

/**
 * The step after this one (the last stays).
 */
export function nextStep(step: StepKey): StepKey {
  return STEPS[Math.min(stepIndex(step) + 1, STEPS.length - 1)] ?? step
}

/**
 * The step before this one, or null on the first.
 */
export function previousStep(step: StepKey): StepKey | null {
  const index = stepIndex(step)

  return index > 0 ? STEPS[index - 1] ?? null : null
}

/**
 * What the primary footer button does on a step.
 */
export function primaryAction(step: StepKey, facts: FlowFacts): PrimaryAction {
  if (step === 'vault') {
    if (facts.vaultCreated) {
      return 'continue'
    }

    return facts.vaultDraft || facts.vaultRequired ? 'createVault' : 'skipVault'
  }

  if (step === 'agent') {
    switch (facts.agentStage) {
      case 'connected':
      case 'issued':
        return 'open'
      case 'model':
        return 'connect'
      case 'token':
        return 'createToken'
      default:
        return 'later'
    }
  }

  return 'continue'
}

/**
 * Whether the primary action can run now.
 */
export function canRunPrimary(step: StepKey, facts: FlowFacts): boolean {
  if (facts.busy) {
    return false
  }

  const action = primaryAction(step, facts)

  if (action === 'createVault') {
    return facts.vaultValid
  }

  if (action === 'connect') {
    return facts.modelReady
  }

  if (action === 'createToken') {
    return facts.tokenValid
  }

  return true
}

/**
 * Whether Back is offered: not on the first step and not while saving.
 * Inside the agent step Back first returns to the choice before.
 */
export function canGoBack(step: StepKey, facts: FlowFacts): boolean {
  return !facts.busy && previousStep(step) !== null
}

/**
 * Whether a key press should run the primary action.
 */
export function enterContinues(key: KeyFacts): boolean {
  if (key.key !== 'Enter' || key.modified || key.composing || key.handled || key.editable) {
    return false
  }

  return !OWN_ENTER.includes(key.tag) && !OWN_KEYS.includes(key.role ?? '')
}

/**
 * Whether a key press should go one step back. Escape while typing in a
 * field only leaves the field (the caller blurs it).
 */
export function escapeGoesBack(key: KeyFacts, step: StepKey, facts: FlowFacts): boolean {
  if (key.key !== 'Escape' || key.modified || key.composing || key.handled || key.editable || TYPING.includes(key.tag)) {
    return false
  }

  return !OWN_KEYS.includes(key.role ?? '') && canGoBack(step, facts)
}

/**
 * The facts of a keyboard event the two key rules look at.
 */
export function keyFacts(event: KeyboardEvent): KeyFacts {
  const target = event.target instanceof HTMLElement ? event.target : null
  const owner = target?.closest?.('[role]') as HTMLElement | null

  return {
    key:       event.key,
    tag:       target?.tagName ?? '',
    role:      owner?.getAttribute('role') ?? null,
    editable:  target?.isContentEditable ?? false,
    modified:  event.ctrlKey || event.metaKey || event.altKey || event.shiftKey,
    composing: event.isComposing,
    handled:   event.defaultPrevented,
  }
}
