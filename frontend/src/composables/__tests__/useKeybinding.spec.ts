// @vitest-environment happy-dom
import { mount } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { describe, expect, it, vi } from 'vitest'
import { useKeybinding } from '@/composables/useKeybinding'

function press(prevented: boolean): void {
  const event = new KeyboardEvent('keydown', { key: 'b', code: 'KeyB', ctrlKey: true, cancelable: true })

  if (prevented) {
    event.preventDefault()
  }

  window.dispatchEvent(event)
}

describe('page shortcuts', () => {
  it('leaves a key the focused field already used alone', () => {
    const run = vi.fn()
    const page = mount(defineComponent({
      setup() {
        useKeybinding('b', run, { metaOrCtrl: true })

        return () => h('div')
      },
    }))

    press(true)
    expect(run).not.toHaveBeenCalled()

    press(false)
    expect(run).toHaveBeenCalledOnce()
    page.unmount()
  })
})
