import { describe, expect, it } from 'vitest'
import { DEFAULT_PROFILE, SCAN_PROFILES, profileOf } from '../scanProfiles'

describe('profileOf', () => {
  it('offers Full, Standard and Quick, and starts from Standard', () => {
    expect(SCAN_PROFILES.map((profile) => profile.id)).toEqual(['full', 'standard', 'quick'])
    expect(DEFAULT_PROFILE.id).toBe('standard')
  })

  it('recognises each profile whatever the order of its lists', () => {
    for (const profile of SCAN_PROFILES) {
      expect(profileOf({ ...profile, engines: [...profile.engines].reverse() })).toBe(profile.id)
    }
  })

  it('is nobody once a setting is changed', () => {
    for (const change of [{ tags: 'xss' }, { depth: '4' }, { requests: '999' }, { engines: ['crawler'] }]) {
      expect(profileOf({ ...DEFAULT_PROFILE, ...change })).toBeNull()
    }
  })

  it('researches with a model only in Full', () => {
    expect(SCAN_PROFILES.filter((profile) => profile.engines.includes('research')).map((profile) => profile.id)).toEqual(['full'])
  })
})
