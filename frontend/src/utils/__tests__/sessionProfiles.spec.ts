import { describe, expect, it } from 'vitest'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import { sessionProfileMenu } from '../menus/sessionProfile'
import { menuIds } from '../menus/types'
import { draftOf, draftProblem, emptyDraft, inputOf } from '../sessionProfiles'

const PROFILE = {
  id: 1, name: 'Admin', role: 'admin', description: null,
  headers: [{ name: 'Authorization', hint: 'abcd' }],
  cookies: [{ name: 'session', domain: 'app.test', path: '/', host_only: true, hint: '1234' }],
  check: { method: 'GET', url: 'https://app.test/api/me', expect_status: 200, expect_text: null },
  health: 'healthy', health_note: null, health_checked_at: null, created_at: '2026-11-30T00:00:00Z', updated_at: null,
} as SessionProfile

describe('session profile drafts', () => {
  it('keeps stored values unless a new one is typed', () => {
    const draft = draftOf(PROFILE)

    expect(inputOf(draft).headers).toEqual([{ name: 'Authorization', value: null }])

    draft.headers[0]!.value = 'Bearer new'
    draft.cookies.push({ name: 'csrf', value: 'x', domain: 'app.test', path: '', host_only: false, kept: false })

    const input = inputOf(draft)

    expect(input.headers).toEqual([{ name: 'Authorization', value: 'Bearer new' }])
    expect(input.cookies?.[1]).toEqual({ name: 'csrf', value: 'x', domain: 'app.test', path: '/', host_only: false })
    expect(input.check).toEqual({ method: 'GET', url: 'https://app.test/api/me', expect_status: 200, expect_text: null })
  })

  it('says what is missing before saving', () => {
    const draft = emptyDraft()

    expect(draftProblem(draft)).toMatch(/Name/)

    draft.name = 'Guest'
    draft.headers.push({ name: 'X-Key', value: '', kept: false })

    expect(draftProblem(draft)).toMatch(/header/)

    draft.headers = []
    draft.checkUrl = 'ftp://x'

    expect(draftProblem(draft)).toMatch(/check URL/)
  })

  it('offers checking only with a check request, signing in only with a recipe', () => {
    expect(menuIds(sessionProfileMenu(PROFILE))).toEqual(['check', 'edit', 'login', 'signin', 'delete'])
    expect(sessionProfileMenu(PROFILE).find((item) => item.id === 'signin')?.disabled).toBe(true)
    expect(sessionProfileMenu({ ...PROFILE, has_login: true }).find((item) => item.id === 'signin')?.disabled).toBe(false)
    expect(sessionProfileMenu({ ...PROFILE, check: null }).find((item) => item.id === 'check')?.disabled).toBe(true)
  })
})
