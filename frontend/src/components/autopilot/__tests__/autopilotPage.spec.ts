// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import PAutopilotPage from '@/components/autopilot/PAutopilotPage.vue'
import type { AutopilotRun } from '@/api/autopilotTypes'
import { useAutopilotStore } from '@/stores/autopilot'

vi.mock('vue-router', async (load) => ({ ...(await load<typeof import('vue-router')>()), useRouter: () => ({ push: vi.fn() }) }))

const STUBS = { PBackLink: true, PMoreMenu: { template: '<div />' } }

function run(overrides: Partial<AutopilotRun> = {}): AutopilotRun {
  return {
    id: 1,
    target_id: 1,
    target_identifier: 'example.test',
    scan_id: 9,
    report_id: null,
    goal: null,
    goal_applied: true,
    unattended: true,
    status: 'running',
    stage: 'scan',
    actor: 'user',
    timeline: [],
    summary: { findings_total: 0, findings_proven: 0, findings_tentative: 0, checks_skipped: [] },
    error: null,
    started_at: null,
    finished_at: null,
    created_at: new Date().toISOString(),
    ...overrides,
  }
}

describe('changing a run\'s goal from its page', () => {
  let redirect: ReturnType<typeof vi.fn>

  beforeEach(() => {
    setActivePinia(createPinia())
    redirect = vi.fn(async () => undefined)
    useAutopilotStore().redirect = redirect as never
  })

  it('offers to set one while there is none yet', async () => {
    const wrapper = mount(PAutopilotPage, { props: { run: run() }, global: { stubs: STUBS } })

    expect(wrapper.text()).toContain('None yet')

    await wrapper.find('.p-ap__goaledit').trigger('click')
    await wrapper.find('textarea').setValue('Look at authentication')
    await wrapper.find('form').trigger('submit')

    expect(redirect).toHaveBeenCalledWith(1, 'Look at authentication')
  })

  it('lets an active run be redirected to a new goal', async () => {
    const wrapper = mount(PAutopilotPage, { props: { run: run({ goal: 'Look at auth' }) }, global: { stubs: STUBS } })

    expect(wrapper.text()).toContain('Look at auth')

    await wrapper.find('.p-ap__goaledit').trigger('click')
    await wrapper.find('textarea').setValue('Look at IDOR instead')
    await wrapper.find('form').trigger('submit')

    expect(redirect).toHaveBeenCalledWith(1, 'Look at IDOR instead')
  })

  it('discards the draft on cancel, without redirecting', async () => {
    const wrapper = mount(PAutopilotPage, { props: { run: run({ goal: 'Look at auth' }) }, global: { stubs: STUBS } })

    await wrapper.find('.p-ap__goaledit').trigger('click')
    await wrapper.find('textarea').setValue('Something else entirely')
    await wrapper.find('.p-ap__goalacts button[type="button"]').trigger('click')

    expect(redirect).not.toHaveBeenCalled()
    expect(wrapper.find('textarea').exists()).toBe(false)
    expect(wrapper.text()).toContain('Look at auth')
  })

  it('says so while a goal still waits to be told', () => {
    const told = mount(PAutopilotPage, { props: { run: run({ goal: 'Look at auth', goal_applied: true }) }, global: { stubs: STUBS } })
    const waiting = mount(PAutopilotPage, { props: { run: run({ goal: 'Look at auth', goal_applied: false }) }, global: { stubs: STUBS } })

    expect(told.text()).not.toContain('Telling the research')
    expect(waiting.text()).toContain('Telling the research')
  })

  it('offers no control once the run has finished', () => {
    const wrapper = mount(PAutopilotPage, { props: { run: run({ status: 'completed', goal: 'Look at auth' }) }, global: { stubs: STUBS } })

    expect(wrapper.find('.p-ap__goaledit').exists()).toBe(false)
    expect(wrapper.text()).toContain('Look at auth')
  })
})
