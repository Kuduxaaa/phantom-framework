// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'

const calls: string[][] = []

vi.mock('@/api/resources', () => ({
  referencesApi: {
    resolve: async (_vaultId: number, texts: string[]) => {
      calls.push(texts)

      return {
        results: texts.map((text) => [...text.matchAll(/\[\[([a-z_]+):(\d+)\]\]/g)].map((match) => ({
          kind: match[1], id: Number(match[2]), label: match[2] === '7' ? 'Open redirect' : `${match[1]} ${match[2]}`, exists: match[2] === '7', alias: null,
        }))),
      }
    },
  },
}))

const { default: PAgentEvidence } = await import('@/components/agent/PAgentEvidence.vue')
const { cites, summary } = await import('@/utils/agent/evidence')

describe('evidence line', () => {
  it('counts cited references found and not found in the vault, in one request for several replies', async () => {
    const first = mount(PAgentEvidence, { props: { vaultId: 1, messageId: 10, text: 'Confirmed in [[finding:7]]; leaks in [[flow:999]].' } })
    const second = mount(PAgentEvidence, { props: { vaultId: 1, messageId: 11, text: 'See [[finding:7]].' } })

    await new Promise((resolve) => setTimeout(resolve, 60))
    await flushPromises()

    expect(calls).toHaveLength(1)
    expect(calls[0]).toHaveLength(2)
    expect(first.text()).toContain('1 cited, found here')
    expect(first.text()).toContain('1 cited, not found here')
    expect(second.text()).not.toContain('not found')
    expect(first.emitted('links')?.[0]?.[0]).toHaveLength(2)
  })

  it('says a long reply cites no evidence, and stays quiet for a short one', () => {
    const long = mount(PAgentEvidence, { props: { vaultId: 1, messageId: 12, text: 'x'.repeat(300) } })
    const short = mount(PAgentEvidence, { props: { vaultId: 1, messageId: 13, text: 'Done.' } })

    expect(long.text()).toContain('No evidence cited')
    expect(short.text()).toBe('')
  })

  it('reads references and summarises them', () => {
    expect(cites('see [[flow:12|login]]')).toBe(true)
    expect(cites('no refs here')).toBe(false)
    expect(summary([{ kind: 'flow', id: 1, label: 'a', exists: true, alias: null }, { kind: 'note', id: 2, label: 'b', exists: false, alias: null }])).toEqual({ found: 1, missing: 1, cited: true })
  })
})
