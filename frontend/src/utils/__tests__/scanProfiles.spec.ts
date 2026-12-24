import { describe, expect, it } from 'vitest'
import { SCAN_PROFILES, profileOf } from '../scanProfiles'

describe('profileOf', () => {
  it('recognises each profile whatever the order of its lists', () => {
    for (const profile of SCAN_PROFILES) {
      expect(profileOf({ ...profile, engines: [...profile.engines].reverse() })).toBe(profile.id)
    }
  })

  it('is nobody once a setting is changed', () => {
    expect(profileOf({ ...SCAN_PROFILES[0]!, tags: 'xss' })).toBeNull()
    expect(profileOf({ ...SCAN_PROFILES[0]!, depth: '5' })).toBeNull()
  })

  it('never sends payloads when it only crawls', () => {
    const crawl = SCAN_PROFILES.find((profile) => profile.id === 'crawl')!

    expect(crawl.engines).toEqual(['crawler'])
    expect(crawl.access).toBe(false)
  })
})
