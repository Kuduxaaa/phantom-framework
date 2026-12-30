// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Integration } from '@/api/integrationTypes'

const calls: Array<[string, ...unknown[]]> = []

function service(fields: Partial<Integration> = {}): Integration {
  return { kind: 'slack', state: 'not_connected', connected: false, paused: false, account: null, acts_as: null, token_hint: null, places: [], provider_id: null, link_base_url: null, error: null, connected_at: null, last_question_at: null, ...fields }
}

const listening = service({ state: 'listening', connected: true, account: 'Acme', token_hint: 'k9Qz', places: [{ id: 'C1', name: 'security' }], provider_id: 1, connected_at: '2026-12-01T10:00:00Z' })

vi.mock('@/api/realtime', () => ({ realtime: { on: vi.fn() } }))

vi.mock('@/api/resources', () => ({
  integrationsApi: {
    list: async () => [service(), service({ kind: 'linear' })],
    connectSlack: async (input: unknown) => {
      calls.push(['connectSlack', input])

      return service({ state: 'needs_places', connected: true, token_hint: 'abcd' })
    },
    update: async (kind: string, input: unknown) => {
      calls.push(['update', kind, input])

      return listening
    },
    places: async () => [{ id: 'C1', name: 'security' }, { id: 'C2', name: 'triage', private: true }, { id: 'C3', name: 'general', member: false }],
    questions: async () => [],
    setup: async () => ({ kind: 'slack', create_url: 'https://api.slack.com/apps?new_app=1', scopes: ['app_mentions:read', 'chat:write'], manifest: '{"settings":{"socket_mode_enabled":true}}', app_token_scope: 'connections:write', command: '/phantom' }),
    test: async () => ({ ok: false, message: 'token revoked' }),
    disconnect: async (kind: string) => {
      calls.push(['disconnect', kind])
    },
  },
  providersApi: { list: async () => [] },
}))

const { default: PIntegrationEntry } = await import('@/components/settings/integrations/PIntegrationEntry.vue')

const stubs = { RouterLink: { template: '<a><slot /></a>' } }

function entry(item: Integration) {
  return mount(PIntegrationEntry, { props: { item, providers: [] }, global: { stubs } })
}

describe('Slack and Linear in Settings', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    calls.splice(0)
  })

  it('shows nothing but Connect until the user starts', () => {
    const wrapper = entry(service())

    expect(wrapper.findAll('button').map((button) => button.text())).toEqual(['Connect'])
    expect(wrapper.find('input').exists()).toBe(false)
  })

  it('connects only with both tokens and the agreement to what leaves', async () => {
    const wrapper = entry(service())

    await wrapper.find('button').trigger('click')
    await flushPromises()

    expect(wrapper.find('pre').text()).toContain('socket_mode_enabled')
    expect(wrapper.text()).toContain('connections:write')
    expect(wrapper.find('a[href="https://api.slack.com/apps?new_app=1"]').exists()).toBe(true)

    const submit = wrapper.find('button[type="submit"]')
    const [bot, app] = wrapper.findAll('input[type="password"]')

    await bot!.setValue('xoxb-1234567890')
    await app!.setValue('wrong-1234567890')
    await wrapper.find('input[type="checkbox"]').setValue(true)

    expect(wrapper.text()).toContain('should start with xapp-')
    expect(submit.attributes('disabled')).toBeDefined()

    await app!.setValue('xapp-1234567890')
    await wrapper.find('input[type="checkbox"]').setValue(false)

    expect(submit.attributes('disabled')).toBeDefined()

    await wrapper.find('input[type="checkbox"]').setValue(true)
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(calls).toEqual([['connectSlack', { bot_token: 'xoxb-1234567890', app_token: 'xapp-1234567890', provider_id: null, confirm_sharing: true }]])
  })

  it('says what is wrong, shows that credentials are set and never their value', () => {
    const wrapper = entry(service({ ...listening, state: 'error', error: 'Slack refused the bot token' }))

    expect(wrapper.find('[role="alert"]').text()).toContain('Slack refused the bot token')
    expect(wrapper.text()).toContain('bot token ends in …k9Qz')
    expect(wrapper.find('input[type="password"]').exists()).toBe(false)
  })

  it('gives rejected credentials a state of their own, with Replace', async () => {
    const wrapper = entry(service({ ...listening, state: 'error', error: 'invalid_auth', error_code: 'token_rejected' }))

    expect(wrapper.find('.p-integration__state').text()).toBe('Credentials rejected')
    expect(wrapper.find('[role="alert"]').text()).toContain('expired or were revoked')

    await wrapper.find('[role="alert"] button').trigger('click')

    expect(wrapper.findAll('input[type="password"]')).toHaveLength(2)
  })

  it('names the permissions when one is missing', async () => {
    const wrapper = entry(service({ ...listening, state: 'error', error: 'missing_scope', error_code: 'missing_scope' }))

    await flushPromises()

    expect(wrapper.find('.p-integration__state').text()).toBe('Permission missing')
    expect(wrapper.find('[role="alert"]').text()).toContain('Needed: app_mentions:read, chat:write')
  })

  it('sends the whole selection of channels, not a change to it', async () => {
    const wrapper = entry(listening)

    await wrapper.findAll('button').find((button) => button.text() === 'Change')!.trigger('click')
    await flushPromises()

    expect(wrapper.text()).toContain('not a member')

    await wrapper.findAll('input[type="checkbox"]')[1]!.setValue(true)
    await wrapper.findAll('button').find((button) => button.text() === 'Allow the selected')!.trigger('click')
    await flushPromises()

    expect(calls).toEqual([['update', 'slack', { place_ids: ['C1', 'C2'] }]])
  })

  it('asks before disconnecting', async () => {
    const wrapper = entry(listening)

    await wrapper.findAll('button').find((button) => button.text() === 'Disconnect')!.trigger('click')

    expect(calls).toEqual([])
    expect(wrapper.text()).toContain('Forget the credentials of Slack')

    await wrapper.find('.p-row-confirm .is-danger').trigger('click')
    await flushPromises()

    expect(calls).toEqual([['disconnect', 'slack']])
  })
})
