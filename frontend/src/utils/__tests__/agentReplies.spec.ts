import { describe, expect, it } from 'vitest'
import type { Message } from '@/api/bridgeTypes'
import type { TimelineRow } from '@/utils/agent/timeline'
import { latestAgentTurn, shortAgo, turnReply } from '@/utils/agent/replies'
import { replyBlocks } from '@/utils/agent/replyBlocks'
import { threadTurns } from '@/utils/agent/turns'
import { parseMarkdown } from '@/utils/notes/markdown'

function message(id: number, sender: Message['sender']['kind'], type: Message['type'], extra: Partial<Message> = {}): Message {
  return {
    id, seq: id, conversation_id: 1, sender: { kind: sender, agent_id: sender === 'user' ? null : 'agt_1' }, type, content: `m${id}`,
    refs: [], task_id: null, delivery: 'delivered', failed_reason: null, streaming: false, attempts: 0,
    created_at: '2026-11-28T10:00:00Z', delivered_at: null, failed_at: null, ...extra,
  }
}

function rows(...items: Message[]): TimelineRow[] {
  return items.map((item) => ({ kind: 'message', key: `message-${item.id}`, message: item }))
}

const text = (item: Message): string => item.content

describe('agent replies', () => {
  it('joins the written text of a turn and leaves tools, reasoning and approvals out', () => {
    const turns = threadTurns(rows(
      message(1, 'user', 'text'),
      message(2, 'provider', 'reasoning'),
      message(3, 'agent', 'text', { content: 'First **part**' }),
      message(4, 'provider', 'tool_call'),
      message(5, 'agent', 'approval_request'),
      message(6, 'agent', 'text', { content: '  Second  ' }),
    ))

    expect(turnReply(turns[1]!.items, text)).toEqual({ markdown: 'First **part**\n\nSecond', done: true })
  })

  it('is not done while a message streams and is null without text', () => {
    const streaming = threadTurns(rows(message(1, 'agent', 'text', { streaming: true })))
    const silent = threadTurns(rows(message(1, 'provider', 'tool_call'), message(2, 'agent', 'text', { content: ' ' })))

    expect(turnReply(streaming[0]!.items, text)?.done).toBe(false)
    expect(turnReply(silent[0]!.items, text)).toBeNull()
  })

  it('finds the latest agent turn', () => {
    const turns = threadTurns(rows(message(1, 'user', 'text'), message(2, 'agent', 'text'), message(3, 'user', 'text')))

    expect(latestAgentTurn(turns)).toBe('turn-message-2')
    expect(latestAgentTurn(threadTurns(rows(message(1, 'user', 'text'))))).toBeNull()
  })

  it('shortens how long ago', () => {
    const now = new Date('2026-11-28T12:00:00Z')

    expect(shortAgo(null, now)).toBe('')
    expect(shortAgo('nonsense', now)).toBe('')
    expect(shortAgo('2026-11-28T11:59:50Z', now)).toBe('now')
    expect(shortAgo('2026-11-28T11:58:00Z', now)).toBe('2m')
    expect(shortAgo('2026-11-28T08:00:00Z', now)).toBe('4h')
    expect(shortAgo('2026-11-25T12:00:00Z', now)).toBe('3d')
    expect(shortAgo('2026-08-28T12:00:00Z', now)).toBe('3mo')
    expect(shortAgo('2026-11-28T12:05:00Z', now)).toBe('now')
  })
})

describe('reply blocks', () => {
  it('turns bold-only lines into section headings and leaves the rest', () => {
    const blocks = replyBlocks(parseMarkdown('**flow #719 in short:**\n\n⚠️ **Two things:**\n\n**What it does:** asks for a URL.\n\n## Real heading'))

    expect(blocks.map((block) => (block.type === 'heading' ? `h${block.level}` : block.type))).toEqual(['h3', 'h3', 'paragraph', 'h2'])
    expect(blocks[0]).toEqual({ type: 'heading', level: 3, inline: [{ type: 'text', text: 'flow #719 in short:' }] })
  })
})
