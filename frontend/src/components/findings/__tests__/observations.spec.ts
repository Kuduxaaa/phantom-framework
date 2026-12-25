// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Observation } from '@/api/observationTypes'

function observation(fields: Partial<Observation> = {}): Observation {
  return {
    kind: 'lfi', host: 'app.test', title: 'Local file read', severity: 'high', cwe: 'CWE-22',
    text: 'A path points outside the folder.', fix: 'Resolve and check the path.', count: 2,
    examples: [], finding_id: null, ...fields,
  }
}

const data = {
  read: 10,
  items: [
    observation(),
    observation({ kind: 'error', host: 'api.test', title: 'Error details shown to visitors', text: 'A stack trace is returned.' }),
  ],
  tokens: [] as number[],
}

vi.mock('@/api/resources', () => ({
  observationsApi: {
    list: async () => data,
    record: async () => ({ finding_id: 1 }),
    tokens: async () => ({ tried: 0, tokens: [] }),
  },
}))

const { default: PObservations } = await import('@/components/findings/PObservations.vue')

async function shown(query: string) {
  setActivePinia(createPinia())

  const wrapper = mount(PObservations, { props: { query } })

  await flushPromises()

  return wrapper
}

describe('passive observations narrow with the findings search', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('shows every waiting observation with no query', async () => {
    const wrapper = await shown('')

    expect(wrapper.find('.p-observed').exists()).toBe(true)
    expect(wrapper.findAll('.p-observed__row')).toHaveLength(2)
  })

  it('keeps only the observations that match the query', async () => {
    const wrapper = await shown('local')

    expect(wrapper.findAll('.p-observed__row')).toHaveLength(1)
    expect(wrapper.text()).toContain('Local file read')
    expect(wrapper.text()).not.toContain('Error details shown to visitors')
  })

  it('hides the whole section when nothing matches', async () => {
    const wrapper = await shown('zzzznomatch')

    expect(wrapper.find('.p-observed').exists()).toBe(false)
  })
})
