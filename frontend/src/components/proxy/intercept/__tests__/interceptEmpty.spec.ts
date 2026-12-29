// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import type { InterceptOptions } from '@/api/types'
import PInterceptEmpty from '@/components/proxy/intercept/PInterceptEmpty.vue'
import { useInterceptStore } from '@/stores/intercept'

describe('the empty Intercept pane', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it.each([
    [true, 'Turn intercept off'],
    [false, 'Turn intercept on'],
  ])('toggles from its button when enabled is %s', async (enabled, label) => {
    useInterceptStore().options = { enabled, requests: true, responses: false, timeout: 300 } as unknown as InterceptOptions

    const wrapper = mount(PInterceptEmpty)
    const buttons = wrapper.findAll('button')

    expect(buttons).toHaveLength(1)
    expect(buttons[0]!.text()).toBe(label)

    await buttons[0]!.trigger('click')

    expect(wrapper.emitted('toggle')).toHaveLength(1)
  })
})
