// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const decided: [number, boolean][] = []

vi.mock('@/api/resources', () => ({
  approvalsApi: {
    mode: async () => ({ mode: 'ask' }),
    saveMode: async (mode: string) => ({ mode }),
    list: async () => [
      { id: 7, operation: 'scan', host: 'api.acme.test', agent_id: null, agent_label: 'phm_pat_ab12…', status: 'pending', created_at: new Date().toISOString(), decided_at: null, used_at: null, expires_at: new Date().toISOString() },
      { id: 6, operation: 'attack', host: 'old.acme.test', agent_id: null, agent_label: null, status: 'denied', created_at: new Date().toISOString(), decided_at: null, used_at: null, expires_at: new Date().toISOString() },
    ],
    decide: async (id: number, approve: boolean) => {
      decided.push([id, approve])

      return { id, operation: 'scan', host: 'api.acme.test', agent_id: null, agent_label: null, status: approve ? 'approved' : 'denied', created_at: new Date().toISOString(), decided_at: new Date().toISOString(), used_at: null, expires_at: new Date().toISOString() }
    },
  },
}))

const { default: PSettingsApprovals } = await import('@/components/settings/PSettingsApprovals.vue')

describe('agent approvals card', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    decided.splice(0)
  })

  it('lists waiting requests apart from decided ones and approves one once', async () => {
    const wrapper = mount(PSettingsApprovals, { attachTo: document.body })

    await flushPromises()

    const waiting = wrapper.find('[aria-label="Waiting for you"]')

    expect(waiting.text()).toContain('Scan api.acme.test')
    expect(waiting.text()).not.toContain('old.acme.test')
    expect(wrapper.find('[aria-label="Recent decisions"]').text()).toContain('denied')

    const approve = waiting.findAll('button').find((button) => button.text() === 'Approve once')

    await approve!.trigger('click')
    await flushPromises()

    expect(decided).toEqual([[7, true]])
    expect(wrapper.find('[aria-label="Waiting for you"]').exists()).toBe(false)
    expect(wrapper.find('[aria-label="Recent decisions"]').text()).toContain('approved')

    wrapper.unmount()
  })
})
