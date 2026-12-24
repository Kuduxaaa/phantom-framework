// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import type { Task } from '@/api/bridgeTypes'
import PAgentTask from '@/components/agent/PAgentTask.vue'

function task(fields: Partial<Task> = {}): Task {
  return {
    id: 4, conversation_id: 2, action: 'reply', state: 'running', state_reason: null,
    progress: { percent: null, text: 'Checking', plan: [
      { title: 'Read the login flows', state: 'done' },
      { title: 'Check the redirect parameter', state: 'running' },
      { title: 'Write the finding', state: 'pending' },
    ] },
    result_text: null, result_refs: [], context_refs: [], error: null,
    ...fields,
  } as unknown as Task
}

describe('task plan', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('shows the plan as an ordered checklist with each step state', () => {
    const wrapper = mount(PAgentTask, { props: { task: task() } })
    const steps = wrapper.findAll('.p-task__plan li')

    expect(steps.map((step) => step.attributes('data-state'))).toEqual(['done', 'running', 'pending'])
    expect(steps[1]!.text()).toContain('Check the redirect parameter')
    expect(steps[1]!.text()).toContain('in progress')
  })

  it('shows no plan when the agent shared none', () => {
    const wrapper = mount(PAgentTask, { props: { task: task({ progress: { percent: 20, text: 'working' } } as Partial<Task>) } })

    expect(wrapper.find('.p-task__plan').exists()).toBe(false)
  })
})
