// @vitest-environment happy-dom
import { createPinia, setActivePinia } from 'pinia'
import { createApp, h, nextTick, reactive } from 'vue'
import { beforeEach, describe, expect, it } from 'vitest'
import type { Message } from '@/api/bridgeTypes'
import PAgentTools from '../PAgentTools.vue'

const call = (id: number) => ({ id, type: 'tool_call', content: `flow_get {"flow_id":${id}}`, refs: [], created_at: null, completed_at: null }) as unknown as Message

describe('tool steps of a working agent', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('shows the newest while it works and folds when it is done', async () => {
    const props = reactive({ messages: Array.from({ length: 8 }, (_, index) => call(index + 1)), live: true })
    const host = document.createElement('div')
    const app = createApp({ render: () => h(PAgentTools, props) })
    app.use(createPinia()).mount(host)

    const list = (): HTMLElement => host.querySelector<HTMLElement>('.p-tools__list')!

    expect(list().style.display).toBe('')
    expect(host.querySelectorAll('.p-step')).toHaveLength(6)
    expect(host.textContent).toContain('request #8')

    host.querySelector<HTMLButtonElement>('.p-tools__earlier')!.click()
    await nextTick()
    expect(host.querySelectorAll('.p-step')).toHaveLength(8)

    props.live = false
    await nextTick()
    expect(list().style.display).toBe('none')

    host.querySelector<HTMLButtonElement>('.p-tools__chip')!.click()
    await nextTick()
    expect(list().style.display).toBe('')
    app.unmount()
  })
})
