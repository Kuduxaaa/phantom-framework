import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { isSetUp } from '@/composables/useModules'
import { useNavPins } from '@/composables/useNavPins'
import { useBountyStore } from '@/stores/bounty'

const api = vi.hoisted(() => ({ accounts: vi.fn(), connect: vi.fn(), disconnect: vi.fn(), directory: vi.fn(async () => ({ items: [], total: 0 })) }))

vi.mock('@/api/resources', () => ({ bountyApi: api }))

const ACCOUNT = { id: 1, provider: 'hackerone', label: 'HackerOne', username: 'me', status: 'connected' }

describe('the Programs page in the menus', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('comes with the first account and goes with the last', async () => {
    const bounty = useBountyStore()
    const pins = useNavPins()

    api.accounts.mockResolvedValueOnce([])
    api.connect.mockResolvedValueOnce(ACCOUNT)
    pins.toggle('programs')

    await bounty.loadAccounts()
    expect(isSetUp('programs')).toBe(false)
    expect(pins.pinned.value.map((entry) => entry.id)).not.toContain('programs')

    await bounty.connect({ provider: 'hackerone', label: 'HackerOne', username: 'me', token: 'x' })
    expect(isSetUp('programs')).toBe(true)
    expect(pins.pinned.value.map((entry) => entry.id)).toContain('programs')

    await bounty.disconnect(1)
    expect(isSetUp('programs')).toBe(false)
    expect(isSetUp('scans')).toBe(true)
  })
})
