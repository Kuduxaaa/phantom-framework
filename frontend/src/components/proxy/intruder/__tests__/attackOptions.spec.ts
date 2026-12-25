// @vitest-environment happy-dom
import { createPinia } from 'pinia'
import { createApp, h, nextTick, reactive, ref } from 'vue'
import { describe, expect, it } from 'vitest'
import type { AttackDraftState } from '@/composables/useAttackDraft'
import PAttackOptions from '../PAttackOptions.vue'

describe('attack options', () => {
  it('says the range when a typed number is outside it', async () => {
    const draft = reactive({ options: { concurrency: 4, rate: 10, jitter_ms: 0, timeout: 30, retries: 1, auth_failures: 20 } })
    const host = document.createElement('div')
    const app = createApp({ render: () => h(PAttackOptions, { state: { draft, editable: ref(true) } as unknown as AttackDraftState }) })
    app.use(createPinia()).mount(host)

    const rate = host.querySelectorAll<HTMLInputElement>('input[type=number]')[1]!

    rate.value = '-3'
    rate.dispatchEvent(new Event('change'))
    await nextTick()
    expect(draft.options.rate).toBe(0.5)
    expect(host.textContent).toContain('Allowed: 0.5 to 50')

    rate.value = '12'
    rate.dispatchEvent(new Event('change'))
    await nextTick()
    expect(draft.options.rate).toBe(12)
    expect(host.textContent).not.toContain('Allowed:')
    app.unmount()
  })
})
