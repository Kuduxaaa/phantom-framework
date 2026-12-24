import { describe, expect, it } from 'vitest'
import type { Message } from '@/api/bridgeTypes'
import { contiguousSeq, hasGap, isNewer, mergeMessages } from '@/utils/agent/messages'
import { applyDelta, displayText } from '@/utils/agent/stream'

function message(id: number, seq: number, extra: Partial<Message> = {}): Message {
  return {
    id, seq, conversation_id: 1, sender: { kind: 'agent', agent_id: 'agt_1' }, type: 'text', content: `m${id}`,
    refs: [], task_id: null, delivery: 'delivered', failed_reason: null, streaming: false, attempts: 0,
    created_at: null, delivered_at: null, failed_at: null, completed_at: '2026-11-28T10:00:00Z', ...extra,
  }
}

describe('delta assembly by offset', () => {
  it('appends pieces in order', () => {
    let buffer = applyDelta(undefined, 0, 'Hel')

    buffer = applyDelta(buffer, 3, 'lo')

    expect(buffer).toEqual({ text: 'Hello', gap: false })
  })

  it('ignores a repeated piece and keeps only the new part of an overlap', () => {
    const buffer = applyDelta(applyDelta(undefined, 0, 'Hello'), 0, 'Hello')

    expect(buffer.text).toBe('Hello')
    expect(applyDelta(buffer, 3, 'lo, world').text).toBe('Hello, world')
  })

  it('marks a gap instead of misplacing a piece past the end', () => {
    const buffer = applyDelta(applyDelta(undefined, 0, 'ab'), 5, 'xyz')

    expect(buffer).toEqual({ text: 'ab', gap: true })
  })

  it('shows the buffer while streaming and the stored text once complete', () => {
    const buffer = applyDelta(undefined, 0, 'partial')

    expect(displayText('', true, buffer)).toBe('partial')
    expect(displayText('final text', false, buffer)).toBe('final text')
  })
})

describe('seq reconciliation', () => {
  it('merges by id, in seq order, without duplicates', () => {
    const merged = mergeMessages([message(1, 1), message(3, 3)], [message(2, 2), message(3, 3)])

    expect(merged.map((item) => item.seq)).toEqual([1, 2, 3])
  })

  it('keeps the more advanced copy of a message', () => {
    const delivered = message(5, 1, { sender: { kind: 'user', agent_id: null }, delivery: 'delivered' })
    const queued = { ...delivered, delivery: 'queued' as const }
    const retried = { ...delivered, delivery: 'queued' as const, attempts: 1 }

    expect(isNewer(delivered, queued)).toBe(false)
    expect(mergeMessages([delivered], [queued])[0]!.delivery).toBe('delivered')
    expect(mergeMessages([delivered], [retried])[0]!.attempts).toBe(1)
  })

  it('replaces a streaming message with its completed copy, never the reverse', () => {
    const open = message(7, 1, { streaming: true, content: '', completed_at: null })
    const done = message(7, 1, { content: 'all of it' })

    expect(mergeMessages([open], [done])[0]!.content).toBe('all of it')
    expect(mergeMessages([done], [open])[0]!.content).toBe('all of it')
  })

  it('finds the contiguous cursor and detects gaps', () => {
    const held = [message(1, 1), message(2, 2), message(4, 4)]

    expect(contiguousSeq(held)).toBe(2)
    expect(hasGap(held, 3)).toBe(false)
    expect(hasGap(held, 5)).toBe(true)
    expect(contiguousSeq([])).toBe(0)
  })
})
