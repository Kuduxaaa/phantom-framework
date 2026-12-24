/**
 * The first-run setup guard: an unset workstation always lands on the
 * onboarding, a set-up one never does unless asked (again, or preview
 * in a development build), and an unknown state redirects nothing.
 */

import { describe, expect, it } from 'vitest'
import { WELCOME_PATH, setupRedirect, welcomeMode } from '../setup/guard'

const FRESH = { completed: false }

const DONE = { completed: true }

const to = (path: string, query: Record<string, unknown> = {}) => ({ path, query })

describe('setupRedirect', () => {
  it.each(['/', '/proxy', '/settings', '/tags/4'])('sends %s to the onboarding when setup is pending', (path) => {
    expect(setupRedirect(to(path), FRESH, false)).toEqual({ path: WELCOME_PATH, replace: true })
  })

  it('lets the onboarding itself through while setup is pending', () => {
    expect(setupRedirect(to(WELCOME_PATH), FRESH, false)).toBeNull()
    expect(setupRedirect(to(WELCOME_PATH, { preview: '1' }), FRESH, true)).toBeNull()
  })

  it('never redirects the app once setup is complete', () => {
    expect(setupRedirect(to('/'), DONE, false)).toBeNull()
    expect(setupRedirect(to('/notes'), DONE, true)).toBeNull()
  })

  it('sends a plain /welcome home once setup is complete', () => {
    expect(setupRedirect(to(WELCOME_PATH), DONE, false)).toEqual({ path: '/', replace: true })
  })

  it('opens the onboarding on purpose: again always, preview only in development', () => {
    expect(setupRedirect(to(WELCOME_PATH, { again: '1' }), DONE, false)).toBeNull()
    expect(setupRedirect(to(WELCOME_PATH, { preview: '1' }), DONE, true)).toBeNull()
    expect(setupRedirect(to(WELCOME_PATH, { preview: '1' }), DONE, false)).toEqual({ path: '/', replace: true })
  })

  it('redirects nothing when the backend could not be asked', () => {
    expect(setupRedirect(to('/'), null, false)).toBeNull()
    expect(setupRedirect(to(WELCOME_PATH), null, false)).toBeNull()
  })
})

describe('welcomeMode', () => {
  it('reads the flags, also as repeated query values', () => {
    expect(welcomeMode({}, true)).toBe('first')
    expect(welcomeMode({ again: '1' }, false)).toBe('again')
    expect(welcomeMode({ again: ['true'] }, false)).toBe('again')
    expect(welcomeMode({ again: '0' }, false)).toBe('first')
  })

  it('treats preview as a development-only mode that wins over again', () => {
    expect(welcomeMode({ preview: '1', again: '1' }, true)).toBe('preview')
    expect(welcomeMode({ preview: '1' }, false)).toBe('first')
  })
})
