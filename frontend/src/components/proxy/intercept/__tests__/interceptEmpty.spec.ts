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
  ])('toggles from the beacon and the button when enabled is %s', async (enabled, label) => {
    useInterceptStore().options = { enabled, requests: true, responses: false, timeout: 300 } as unknown as InterceptOptions

    const wrapper = mount(PInterceptEmpty)
    const [beacon, button] = wrapper.findAll('button')

    expect(beacon!.attributes('aria-label')).toBe(label)
    expect(button!.text()).toBe(label)

    await beacon!.trigger('click')
    await button!.trigger('click')

    expect(wrapper.emitted('toggle')).toHaveLength(2)
  })
})
