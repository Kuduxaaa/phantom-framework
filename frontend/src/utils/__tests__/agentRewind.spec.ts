/**
 * Going back to an edited message keeps what came before it, replaces
 * the message and drops everything after it.
 */

import { describe, expect, it } from 'vitest'
import type { Message } from '@/api/bridgeTypes'
import { rewindMessages } from '@/utils/agent/messages'

function message(id: number, seq: number, content: string): Message {
  return { id, seq, content } as Message
}

describe('rewindMessages', () => {
  it('replaces the edited message and drops what followed it', () => {
    const held = [message(1, 1, 'first'), message(2, 2, 'ask'), message(3, 3, 'answer'), message(4, 4, 'more')]

    expect(rewindMessages(held, message(2, 2, 'ask again'))).toEqual([message(1, 1, 'first'), message(2, 2, 'ask again')])
  })
})
