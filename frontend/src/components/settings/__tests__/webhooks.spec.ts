// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Webhook } from '@/api/webhookTypes'
import { webhookMenu } from '@/utils/menus/webhook'
import { answerOf, looksLocal } from '@/utils/webhooks'

const created: unknown[] = []

vi.mock('@/api/resources', () => ({
  webhooksApi: {
    events: async () => [{ type: 'finding.created', description: 'A finding was recorded' }, { type: 'scan.completed', description: 'A scan finished' }],
    create: async (input: unknown) => {
      created.push(input)

      return { webhook: { id: 1 }, secret: 'whsec_abc' }
    },
  },
}))

const { default: PWebhookForm } = await import('@/components/settings/webhooks/PWebhookForm.vue')

function hook(fields: Partial<Webhook> = {}): Webhook {
  return { id: 1, name: 'Jira', url: 'https://hooks.test/x', mode: 'remote', format: 'phantom', events: ['finding.created'], enabled: true, delivered: 0, failing: 0, created_at: '', updated_at: '', ...fields }
}

describe('webhook form', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    created.splice(0)
  })

  it('asks to confirm a local receiver before it can be created', async () => {
    const wrapper = mount(PWebhookForm)

    await flushPromises()

    const [name, url] = wrapper.findAll('input:not([type])').length ? wrapper.findAll('input:not([type])') : wrapper.findAll('input[type="text"]')

    await name!.setValue('Local bridge')
    await url!.setValue('http://127.0.0.1:9000/hook')

    const submit = wrapper.find('button[type="submit"]')

    expect(wrapper.text()).toContain('Phantom may connect to it')
    expect(submit.attributes('disabled')).toBeDefined()

    await wrapper.findAll('input[type="checkbox"]')[0]!.setValue(true)
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(created).toEqual([{ name: 'Local bridge', url: 'http://127.0.0.1:9000/hook', format: 'phantom', events: ['finding.created'], local_confirmed: true }])
    expect(wrapper.emitted('created')?.[0]?.[0]).toMatchObject({ secret: 'whsec_abc' })
  })
})

describe('webhook helpers', () => {
  it('recognises local receivers', () => {
    expect(looksLocal('http://localhost:8080/h')).toBe(true)
    expect(looksLocal('http://192.168.1.10/h')).toBe(true)
    expect(looksLocal('https://hooks.example.com/h')).toBe(false)
    expect(looksLocal('not a url')).toBe(false)
  })

  it('offers turn on or off by state, and delete last', () => {
    expect(webhookMenu(hook()).map((item) => item.id)).toEqual(['deliveries', 'ping', 'disable', 'rotate', 'delete'])
    expect(webhookMenu(hook({ enabled: false })).map((item) => item.id)).toContain('enable')
  })

  it('shows what answered', () => {
    expect(answerOf({ response_code: 500, error: 'answered 500' } as never)).toBe('500')
    expect(answerOf({ response_code: null, error: 'ConnectError: refused' } as never)).toBe('ConnectError: refused')
  })
})
