// @vitest-environment happy-dom

import { createPinia, setActivePinia } from 'pinia'
import { effectScope, nextTick, ref } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Attack, AttackUpdate } from '@/api/intruderTypes'

const server = vi.hoisted(() => ({ attack: {} as Record<string, unknown>, fail: false, writes: 0 }))

vi.mock('@/api/resources', async (original) => ({
  ...(await original<object>()),
  intruderApi: {
    list:     async () => [],
    update:   async (_id: number, input: AttackUpdate) => {
      if (server.fail) {
        throw new Error('refused')
      }

      server.writes += 1
      server.attack = { ...server.attack, ...input }

      return server.attack
    },
    estimate: async () => ({ can_start: server.attack.port !== 8199, problems: ['8199 is outside the scope'] }),
  },
}))

function attackOf(): Attack {
  return {
    id: 1, name: 'A', status: 'draft', scheme: 'http', host: '127.0.0.1', port: 8198, template: 'GET /?id=§1§ HTTP/1.1\nHost: 127.0.0.1:8198\n\n', strategy: 'sniper',
    payload_sets: [{ position: null, source: { kind: 'list', values: ['1'] }, processing: [] }], matchers: [], options: { rate: 10 },
  } as unknown as Attack
}

async function open() {
  const { useAttackDraft } = await import('../useAttackDraft')
  const state = effectScope().run(() => useAttackDraft(ref(attackOf())))!

  await nextTick()
  await nextTick()

  return state
}

describe('an attack about to start', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    server.attack = attackOf() as unknown as Record<string, unknown>
    server.fail = false
    server.writes = 0
  })

  it('saves the edit made just before Start', async () => {
    const state = await open()

    state.draft.payload_sets = [{ position: null, source: { kind: 'list', values: ['1', '98', '99'] }, processing: [] }]
    state.draft.options = { ...state.draft.options, rate: 1 }

    expect(await state.ready()).toBeNull()
    expect(server.attack).toMatchObject({ options: { rate: 1 }, payload_sets: [{ source: { values: ['1', '98', '99'] } }] })
  })

  it('is refused for the address on screen, and the Host header follows it', async () => {
    const state = await open()

    state.draft.port = 8199

    expect(await state.ready()).toBe('8199 is outside the scope')
    expect(server.attack).toMatchObject({ port: 8199, template: 'GET /?id=§1§ HTTP/1.1\nHost: 127.0.0.1:8199\n\n' })
  })

  it('does not start with older settings when saving fails', async () => {
    const state = await open()

    server.fail = true
    state.draft.port = 9000

    expect(await state.ready()).toContain('not saved')
  })

  it('writes nothing when nothing changed', async () => {
    const state = await open()

    expect(await state.ready()).toBeNull()
    expect(server.writes).toBe(0)
  })
})
