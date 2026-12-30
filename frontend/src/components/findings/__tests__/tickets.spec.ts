// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const created: unknown[] = []
const state = { connected: false, tickets: [] as unknown[] }

vi.mock('@/api/realtime', () => ({ realtime: { on: vi.fn() } }))

vi.mock('@/api/resources', () => ({
  trackersApi: { tickets: async () => state.tickets },
  integrationsApi: {
    list: async () => [{ kind: 'linear', state: state.connected ? 'listening' : 'not_connected', connected: state.connected, places: state.connected ? [{ id: 'T0', name: 'Platform' }, { id: 'T1', name: 'Security' }] : [], default_place_id: state.connected ? 'T1' : null }],
    setup: async () => ({ kind: 'linear', create_url: '', scopes: [], priorities: { critical: 1, high: 2 } }),
    draftIssue: async (findingId: number, teamId: string) => ({ finding_id: findingId, team_id: teamId, title: '[High] SQL injection', description: 'Masked body', priority: 2, existing: [] }),
    createIssue: async (input: unknown) => {
      created.push(input)

      return { id: 9, finding_id: 7, tracker_id: null, tracker_kind: 'linear', key: 'SEC-142', url: 'https://linear.app/acme/issue/SEC-142', closed: false, synced_at: null, created_at: '' }
    },
  },
}))

const { default: PFindingTickets } = await import('@/components/findings/PFindingTickets.vue')

const stubs = { RouterLink: { template: '<a><slot /></a>' } }

describe('tickets of a finding', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    created.splice(0)
    state.connected = false
    state.tickets = []
  })

  it('shows nothing while Linear is not connected and there is no ticket', async () => {
    const wrapper = mount(PFindingTickets, { props: { findingId: 7 }, global: { stubs } })

    await flushPromises()

    expect(wrapper.find('section').exists()).toBe(false)
  })

  it('says whether a ticket is open only where the state is read back: not for Linear while it is not connected', async () => {
    state.tickets = [
      { id: 1, finding_id: 7, tracker_id: 3, tracker_kind: 'github', key: '#12', url: 'https://github.com/acme/web/issues/12', closed: true, synced_at: '', created_at: '' },
      { id: 2, finding_id: 7, tracker_id: null, tracker_kind: 'linear', key: 'SEC-1', url: 'https://linear.app/acme/issue/SEC-1', closed: false, synced_at: null, created_at: '' },
    ]

    const wrapper = mount(PFindingTickets, { props: { findingId: 7 }, global: { stubs } })

    await flushPromises()

    const rows = wrapper.findAll('li')

    expect(rows[0]!.text()).toContain('Closed')
    expect(rows[1]!.find('.p-finding-tickets__state').exists()).toBe(false)
  })

  it('drafts for the default team, creates only from the reviewed draft and then links the issue', async () => {
    state.connected = true

    const wrapper = mount(PFindingTickets, { props: { findingId: 7 }, global: { stubs } })

    await flushPromises()
    await wrapper.find('button').trigger('click')
    await flushPromises()

    expect(created).toEqual([])
    expect(wrapper.text()).toContain('Critical: Urgent, High: High')

    await wrapper.find('input').setValue('SQL injection in order search')
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(created).toEqual([{ finding_id: 7, team_id: 'T1', title: 'SQL injection in order search', description: 'Masked body', priority: 2 }])
    expect(wrapper.find('a[href="https://linear.app/acme/issue/SEC-142"]').text()).toContain('SEC-142')
    expect(wrapper.find('.p-finding-tickets__state').text()).toBe('Open')
  })
})
