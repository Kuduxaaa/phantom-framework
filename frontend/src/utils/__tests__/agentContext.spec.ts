import { describe, expect, it } from 'vitest'
import type { WorkspaceContext } from '@/api/bridgeTypes'
import { boundContext, contextBytes, contextChange, LIMITS, mergeParts } from '@/utils/agent/context'
import { ContextPublisher } from '@/utils/agent/contextPublisher'
import { contextPieces, seesOnlyAgent } from '@/utils/agent/contextSummary'

const BASE = { module: 'proxy', page: 'proxy' }

describe('context builder', () => {
  it('merges module parts on top of the page', () => {
    const context = mergeParts(BASE, [
      { page: 'proxy/history', filters: { host: 'api.example.com', search: '' } },
      { open: [{ kind: 'flow', id: 812 }], selection: { refs: [{ kind: 'flow', id: 812 }, { kind: 'flow', id: 813 }] } },
      { visible: { items: [{ kind: 'flow', id: 812, summary: { method: 'GET', status: 200 } }], total: 730 } },
    ])

    expect(context).toEqual({ module: 'proxy', page: 'proxy/history',
      open: [{ kind: 'flow', id: 812 }],
      selection: { refs: [{ kind: 'flow', id: 812 }, { kind: 'flow', id: 813 }] },
      visible: { items: [{ kind: 'flow', id: 812, summary: { method: 'GET', status: 200 } }], total: 730 },
      filters: { host: 'api.example.com' },
      state: {},
    })
    expect(contextPieces(context)).toEqual(['History', 'request #812', '2 selected', 'filter host=api.example.com'])
    expect(seesOnlyAgent(context)).toBe(false)
  })

  it('knows when the agent sees only the Agent page itself', () => {
    expect(seesOnlyAgent({ module: 'agent', page: 'agent' } as WorkspaceContext)).toBe(true)
    expect(seesOnlyAgent({ module: 'agent', page: 'agent', open: [{ kind: 'note', id: 4 }] } as WorkspaceContext)).toBe(false)
  })

  it('bounds counts, values and the selected text', () => {
    const long = 'x'.repeat(500)
    const context = boundContext({ module: 'Proxy!', page: 'proxy/History?',
      open: Array.from({ length: 30 }, (_, id) => ({ kind: 'flow', id })),
      selection: { refs: [], text: { text: 'y'.repeat(5_000), source: { kind: 'flow', id: 1 } } },
      visible: { items: Array.from({ length: 80 }, (_, id) => ({ kind: 'flow', id, summary: { a: long, b: 1, c: 2, d: 3, e: 4, f: 5, g: 6, h: 7, i: 8, nested: {} as never } })) },
      filters: Object.fromEntries(Array.from({ length: 30 }, (_, index) => [`k${index}`, index])),
      state: { tab: 'response' },
    })

    expect(context.module).toBe('proxy')
    expect(context.page).toBe('proxy/history')
    expect(context.open).toHaveLength(LIMITS.open)
    expect(context.selection?.text?.text).toHaveLength(LIMITS.text)
    expect(Object.keys(context.visible!.items[0]!.summary!)).toHaveLength(LIMITS.summaryKeys)
    expect(String(context.visible!.items[0]!.summary!.a)).toHaveLength(LIMITS.value)
    expect(Object.keys(context.filters!)).toHaveLength(LIMITS.keys)
  })

  it('trims visible rows first to fit the size limit', () => {
    const items = Array.from({ length: 50 }, (_, id) => ({ kind: 'flow' as const, id, summary: { path: `/${'p'.repeat(190)}` } }))
    const context = boundContext({ module: 'proxy', page: 'proxy/history', open: [{ kind: 'flow', id: 1 }], visible: { items } }, 4_000)

    expect(contextBytes(context)).toBeLessThanOrEqual(4_000)
    expect(context.visible!.items.length).toBeLessThan(50)
    expect(context.open).toEqual([{ kind: 'flow', id: 1 }])
  })

  it('replaces on a page change and patches only what changed', () => {
    const first = mergeParts(BASE, [{ page: 'proxy/history', filters: { host: 'a' } }])
    const selected = mergeParts(BASE, [{ page: 'proxy/history', filters: { host: 'a' }, selection: { refs: [{ kind: 'flow', id: 2 }] } }])
    const cleared = mergeParts(BASE, [{ page: 'proxy/history' }])

    expect(contextChange(null, first).kind).toBe('replace')
    expect(contextChange(first, selected)).toEqual({ kind: 'patch', patch: { selection: { refs: [{ kind: 'flow', id: 2 }] } } })
    expect(contextChange(selected, cleared)).toEqual({ kind: 'patch', patch: { selection: null, filters: {} } })
    expect(contextChange(first, first)).toEqual({ kind: 'none' })
    expect(contextChange(first, mergeParts(BASE, [{ page: 'proxy/repeater' }])).kind).toBe('replace')
  })
})

function harness(version = 0) {
  const frames: Record<string, unknown>[] = []
  const timers: (() => void)[] = []
  const saved: number[] = []
  let open = true

  const publisher = new ContextPublisher({
    window:      'w-test',
    version,
    send:        (frame) => (open ? (frames.push(frame), true) : false),
    saveVersion: (value) => saved.push(value),
    schedule:    (run) => timers.push(run) - 1,
    cancel:      (handle) => (timers[handle as number] = () => undefined),
  })

  return { publisher, frames, saved, tick: () => timers.splice(0).forEach((run) => run()), close: () => (open = false), reopen: () => (open = true) }
}

const page = (refs: number[]): WorkspaceContext => mergeParts(BASE, [{ page: 'proxy/history', selection: { refs: refs.map((id) => ({ kind: 'flow' as const, id })) } }])

describe('context publisher', () => {
  it('debounces, replaces first and patches after', () => {
    const { publisher, frames, saved, tick } = harness()

    publisher.update(page([1]))
    publisher.update(page([1, 2]))
    expect(frames).toHaveLength(0)

    tick()
    expect(frames).toHaveLength(1)
    expect(frames[0]).toMatchObject({ op: 'context', window: 'w-test', version: 1, replace: { page: 'proxy/history' } })

    publisher.update(page([3]))
    tick()
    expect(frames[1]).toEqual({ op: 'context', window: 'w-test', version: 2, patch: { selection: { refs: [{ kind: 'flow', id: 3 }] } } })
    expect(saved).toEqual([1, 2])
  })

  it('replaces after a reconnect, a resync, a refusal or a stale version', () => {
    const { publisher, frames, tick, close, reopen } = harness(4)

    close()
    publisher.update(page([1]))
    tick()
    expect(frames).toHaveLength(0)

    reopen()
    publisher.reconnected()
    expect(frames[0]).toMatchObject({ version: 5, replace: {} })

    publisher.reply('context.resync', { status: 'resync', window: 'w-test', version: 5 })
    expect(frames[1]).toMatchObject({ version: 6, replace: {} })

    publisher.reply('context.ack', { status: 'stale', window: 'w-test', version: 40 })
    expect(frames[2]).toMatchObject({ version: 41, replace: {} })

    publisher.reply('context.error', { window: 'w-test', code: 'invalid_value', message: 'too large' })
    expect(publisher.status).toBe('error')

    publisher.update(page([2]))
    tick()
    expect(frames[3]).toMatchObject({ version: 42, replace: {} })

    publisher.reply('context.ack', { status: 'ok', window: 'w-test', version: 42 })
    publisher.reply('context.error', { window: 'another', code: 'x' })
    expect(publisher.status).toBe('ok')
  })
})
