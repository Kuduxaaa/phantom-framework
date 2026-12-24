import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { onBatched } from '@/api/realtimeBatch'
import type { RealtimeMessage } from '@/api/types'
import { countHosts, prependFlows } from '../flowMerge'

describe('prependFlows', () => {
  const rows = (...ids: number[]) => ids.map((id) => ({ id }))

  it('puts a batch on top, newest first', () => {
    const { rows: merged, added } = prependFlows(rows(3, 2, 1), rows(4, 5, 6))

    expect(merged.map((row) => row.id)).toEqual([6, 5, 4, 3, 2, 1])
    expect(added.map((row) => row.id)).toEqual([6, 5, 4])
  })

  it('skips rows already listed or repeated in the batch', () => {
    const { rows: merged, added } = prependFlows(rows(3, 2, 1), rows(3, 4, 4))

    expect(merged.map((row) => row.id)).toEqual([4, 3, 2, 1])
    expect(added.map((row) => row.id)).toEqual([4])
  })

  it('returns the same list when nothing is new', () => {
    const current = rows(2, 1)

    expect(prependFlows(current, rows(1)).rows).toBe(current)
  })

  it('keeps at most max rows, dropping the oldest', () => {
    expect(prependFlows(rows(2, 1), rows(3, 4), 3).rows.map((row) => row.id)).toEqual([4, 3, 2])
  })
})

describe('countHosts', () => {
  it('bumps known hosts and appends new ones in order', () => {
    const hosts = [{ host: 'a.test', in_scope: true, count: 2, in_scope_count: 2 }]

    countHosts(hosts, [
      { host: 'b.test', in_scope: false },
      { host: 'a.test', in_scope: true },
      { host: 'b.test', in_scope: false },
      { host: 'a.test', in_scope: false },
    ])

    expect(hosts).toEqual([
      { host: 'a.test', in_scope: true, count: 4, in_scope_count: 3 },
      { host: 'b.test', in_scope: false, count: 2, in_scope_count: 0 },
    ])
  })
})

describe('onBatched', () => {
  type Handler = (message: RealtimeMessage<any>) => void

  const handlers = new Map<string, Set<Handler>>()

  const client = {
    on(type: string, handler: Handler) {
      handlers.set(type, handlers.get(type) ?? new Set())
      handlers.get(type)!.add(handler)

      return () => handlers.get(type)?.delete(handler)
    },
  }

  const emit = (type: string, data: number) => handlers.get(type)?.forEach((handler) => handler({ type, data }))

  beforeEach(() => {
    vi.useFakeTimers()
    handlers.clear()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('hands over a burst once, in order of arrival', () => {
    const batches: number[][] = []

    onBatched<number>(client, 'proxy.flow', (messages) => batches.push(messages.map((m) => m.data)), 100)

    for (let n = 1; n <= 500; n += 1) {
      emit('proxy.flow', n)
    }

    expect(batches).toEqual([])

    vi.advanceTimersByTime(100)

    expect(batches).toHaveLength(1)
    expect(batches[0]).toHaveLength(500)
    expect(batches[0]!.slice(0, 3)).toEqual([1, 2, 3])
  })

  it('flushes early on demand and stops cleanly', () => {
    const batches: number[][] = []
    const subscription = onBatched<number>(client, 'proxy.flow', (messages) => batches.push(messages.map((m) => m.data)), 100)

    emit('proxy.flow', 1)
    subscription.flush()

    expect(batches).toEqual([[1]])

    emit('proxy.flow', 2)
    subscription.stop()
    emit('proxy.flow', 3)
    vi.advanceTimersByTime(500)

    expect(batches).toEqual([[1]])
  })
})
