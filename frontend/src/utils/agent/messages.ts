/**
 * Keeping a conversation's messages in order. Messages carry a gapless
 * `seq` per conversation; live events and page fetches can arrive in
 * any order and repeat each other, so they are merged by id, the more
 * advanced copy of a message wins, and a `seq` past the next expected
 * one tells the store to fetch what it missed.
 */

import type { Delivery, Message } from '@/api/bridgeTypes'

const RANK: Record<Delivery, number> = {
  queued:    0,
  delivered: 1,
  failed:    1,
}

/**
 * Whether `incoming` is at least as recent as `existing` (the same
 * message seen twice). A retry raises `attempts`; within one attempt a
 * delivery never goes back to queued, and a completed stream never
 * reopens.
 */
export function isNewer(existing: Message, incoming: Message): boolean {
  if (incoming.attempts !== existing.attempts) {
    return incoming.attempts > existing.attempts
  }

  if (existing.completed_at && !incoming.completed_at) {
    return false
  }

  return RANK[incoming.delivery] >= RANK[existing.delivery]
}

/**
 * Merge messages into a conversation's list.
 *
 * Args:
 *     existing: Messages held, in `seq` order.
 *     incoming: New or updated messages, in any order.
 *
 * Returns:
 *     The merged list in `seq` order, without duplicates.
 */
export function mergeMessages(existing: Message[], incoming: Message[]): Message[] {
  const byId = new Map<number, Message>(existing.map((message) => [message.id, message]))

  for (const message of incoming) {
    const held = byId.get(message.id)

    if (!held || isNewer(held, message)) {
      byId.set(message.id, message)
    }
  }

  return [...byId.values()].sort((left, right) => left.seq - right.seq)
}

/**
 * Go back to an edited message: it replaces its earlier copy and
 * everything after it is dropped (Phantom removed it and numbers what
 * comes next from the message).
 */
export function rewindMessages(existing: Message[], edited: Message): Message[] {
  return [...existing.filter((message) => message.seq < edited.seq), edited]
}

/**
 * The highest `seq` held below which every message is present: the
 * cursor to fetch after.
 */
export function contiguousSeq(messages: Message[]): number {
  let expected = 1

  for (const message of messages) {
    if (message.seq > expected) {
      break
    }

    expected = Math.max(expected, message.seq + 1)
  }

  return expected - 1
}

/**
 * Whether a live message leaves a hole: its `seq` is past the next one
 * expected after the contiguous run held.
 */
export function hasGap(messages: Message[], seq: number): boolean {
  return seq > contiguousSeq(messages) + 1
}
