// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import PBrowserWindow from '@/components/browser/PBrowserWindow.vue'

const open = vi.fn(async () => ({ status: 'done' }))

vi.mock('@/stores/browserDrive', () => ({
  useBrowserDriveStore: () => ({ seat: { name: 'one', url: 'http://app.test/old', holder: 'user', live: true }, open, control: vi.fn() }),
}))
vi.mock('@/stores/workspace', () => ({ useWorkspaceStore: () => ({ ready: true }) }))

function field() {
  const wrapper = mount(PBrowserWindow, { attachTo: document.body, global: { stubs: { PBrowserSessions: true, PBrowserScreen: true } } })

  return { wrapper, input: wrapper.get<HTMLInputElement>('input[aria-label="Address"]') }
}

describe('the research browser address bar', () => {
  beforeEach(() => setActivePinia(createPinia()))
  afterEach(() => (document.body.innerHTML = ''))

  it('selects the whole address on the first click', async () => {
    const { input } = field()

    await input.trigger('mousedown', { button: 0 })

    expect(document.activeElement).toBe(input.element)
    expect([input.element.selectionStart, input.element.selectionEnd]).toEqual([0, 'http://app.test/old'.length])
  })

  it('leaves the field when a page opens, so the next click selects again', async () => {
    const { wrapper, input } = field()

    await input.trigger('mousedown', { button: 0 })
    await input.setValue('http://app.test/new')
    await wrapper.get('form').trigger('submit')

    expect(open).toHaveBeenCalledWith('http://app.test/new')
    expect(document.activeElement).not.toBe(input.element)
  })
})
