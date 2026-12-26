// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import type { BrowserSeat } from '@/api/driveTypes'
import PBrowserScreen from '@/components/browser/PBrowserScreen.vue'

const input = vi.hoisted(() => vi.fn(async () => undefined))

vi.mock('@/api/resources', () => ({ driveApi: { input, screen: async () => new Blob(['x']) } }))
vi.mock('@vueuse/core', async (load) => ({
  ...(await load<typeof import('@vueuse/core')>()),
  useElementSize: () => ({ width: ref(800), height: ref(600) }),
}))

async function type(holder: 'user' | 'agent') {
  const wrapper = mount(PBrowserScreen, { props: { seat: { name: 'one', holder, live: true } as BrowserSeat } })

  await flushPromises()

  const event = new InputEvent('beforeinput', { data: 'გამარჯობა', cancelable: true, bubbles: true })

  wrapper.get('.p-screen__view').element.dispatchEvent(event)
  await flushPromises()
  wrapper.unmount()

  return event
}

describe('text without a key press', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    input.mockClear()
  })

  it('goes to the page the user drives', async () => {
    const event = await type('user')

    expect(event.defaultPrevented).toBe(true)
    expect(input).toHaveBeenCalledWith('one', { kind: 'text', text: 'გამარჯობა' })
  })

  it('goes nowhere while an agent drives', async () => {
    const event = await type('agent')

    expect(event.defaultPrevented).toBe(true)
    expect(input).not.toHaveBeenCalled()
  })
})
