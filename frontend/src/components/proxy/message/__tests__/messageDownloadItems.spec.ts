// @vitest-environment happy-dom

import { shallowMount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import { reactive } from 'vue'
import PMessageDownloadItems from '../PMessageDownloadItems.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'

const privacy = reactive({
  policy: { export: { mode: 'redact' } },
  ensure: vi.fn(),
})

vi.mock('@/stores/redaction', () => ({ useRedactionStore: () => privacy }))
vi.mock('vue-router', () => ({ useRouter: () => ({ push: vi.fn() }) }))

describe('message download choices', () => {
  it('explains an unavailable masked download and applies the reveal policy', async () => {
    const wrapper = shallowMount(PMessageDownloadItems, {
      props: { url: '/api/v1/flows/1/body/response', canMask: false },
      global: { renderStubDefaultSlot: true },
    })

    const masked = wrapper.getComponent(DropdownMenuItem)
    expect(masked.props('disabled')).toBe(true)
    expect(wrapper.text()).toContain('Phantom could not decode this body for redaction.')
    expect(wrapper.text()).not.toContain('As captured')

    privacy.policy.export.mode = 'ask'
    await wrapper.vm.$nextTick()
    expect(masked.props('disabled')).toBe(true)
    const captured = wrapper.findAllComponents(DropdownMenuItem).find((item) => item.text() === 'As captured')
    expect(captured?.props('disabled')).toBe(false)

    await wrapper.setProps({ canMask: true })
    expect(masked.props('disabled')).toBe(false)
    expect(wrapper.text()).not.toContain('Phantom could not decode this body for redaction.')
  })
})
