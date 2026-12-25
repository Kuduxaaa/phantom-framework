// @vitest-environment happy-dom

import { describe, expect, it } from 'vitest'
import type { Target } from '@/types'
import { targetAbout } from '@/composables/useTargetDetail'

function target(extra: Partial<Target> = {}): Target {
  return { status: 'ACTIVE', description: null, ...extra } as Target
}

describe('targetAbout', () => {
  it('prefers the description over a scanned origin, so the line never clashes with the name', () => {
    expect(targetAbout(target({ description: 'Authorized test target' }), ['http://127.0.0.1:8198'])).toBe('Authorized test target')
  })

  it('falls back to the scanned origins when there is no description', () => {
    expect(targetAbout(target(), ['http://127.0.0.1:8198'])).toBe('http://127.0.0.1:8198')
  })

  it('is empty when nothing is known', () => {
    expect(targetAbout(target(), [])).toBe('')
  })

  it('reads as archived whatever else it holds', () => {
    expect(targetAbout(target({ status: 'ARCHIVED', description: 'x' }), ['http://127.0.0.1:8198'])).toBe('Archived')
  })
})
