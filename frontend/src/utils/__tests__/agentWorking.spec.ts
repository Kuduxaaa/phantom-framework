import { describe, expect, it } from 'vitest'
import type { Message } from '@/api/bridgeTypes'
import type { TimelineRow } from '@/utils/agent/timeline'
import { elapsedLabel, visibleRows, workingState } from '@/utils/agent/working'

function message(id: number, sender: Message['sender']['kind'], type: Message['type'], extra: Partial<Message> = {}): Message {
  return {
    id, seq: id, conversation_id: 1, vault_id: 1, sender: { kind: sender, agent_id: sender === 'user' ? null : 'agt_1' }, type, content: 'x',
    refs: [], task_id: null, delivery: 'delivered', failed_reason: null, streaming: false, attempts: 0,
    created_at: '2026-11-28T10:00:00Z', delivered_at: '2026-11-28T10:00:02Z', failed_at: null, ...extra,
  }
}

function rows(...items: Message[]): TimelineRow[] {
  return items.map((item) => ({ kind: 'message', key: `message-${item.id}`, message: item }))
}

describe('agent working state', () => {
  it('is working once the agent took the user message and until it answers', () => {
    expect(workingState(rows(message(1, 'user', 'text')), true)).toEqual({ since: '2026-11-28T10:00:02Z' })
    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'agent', 'text')), true)).toBeNull()
  })

  it('counts intermediate steps as working, not answers, approvals or failures', () => {
    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'provider', 'tool_call')), true)).not.toBeNull()
    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'provider', 'reasoning')), true)).not.toBeNull()
    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'agent', 'approval_request')), true)).toBeNull()
    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'agent', 'error')), true)).toBeNull()
    expect(workingState(rows(message(1, 'user', 'text', { delivery: 'failed' })), true)).toBeNull()
  })

  it('keeps working while a message sent meanwhile waits to be read', () => {
    const queued = message(3, 'user', 'text', { delivery: 'queued' })

    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'provider', 'tool_call'), queued), true)).not.toBeNull()
    expect(workingState(rows(message(1, 'user', 'text'), message(2, 'provider', 'text'), queued), true)).toBeNull()
  })

  it('leaves queued messages, visible streams and offline agents alone', () => {
    expect(workingState(rows(message(1, 'user', 'text', { delivery: 'queued' })), true)).toBeNull()
    expect(workingState(rows(message(1, 'user', 'text')), false)).toBeNull()
    expect(workingState(rows(message(1, 'agent', 'text', { streaming: true })), true)).toBeNull()
    expect(workingState(rows(message(1, 'agent', 'text', { streaming: true, content: '' })), true)).not.toBeNull()
    expect(workingState([], true)).toBeNull()
  })

  it('stops once the task after the newest message has ended', () => {
    const task = (state: string) => ({ kind: 'task', key: 'task-1', task: { id: 1, state } }) as unknown as TimelineRow
    const asked = rows(message(1, 'user', 'text'))

    expect(workingState([...asked, task('cancelled')], true)).toBeNull()
    expect(workingState([...asked, task('failed')], true)).toBeNull()
    expect(workingState([...asked, task('running')], true)).not.toBeNull()
  })

  it('stops when the turn was stopped between two steps', () => {
    const task = (state: string) => ({ kind: 'task', key: 'task-7', task: { id: 7, state, completed_at: state === 'cancelled' ? '2026-11-28T10:05:00Z' : null } }) as unknown as TimelineRow
    const [asked, step, steer] = rows(message(1, 'user', 'text'), message(2, 'provider', 'tool_result', { task_id: 7 }), message(3, 'user', 'text'))

    expect(workingState([asked!, task('cancelled'), step!], true)).toBeNull()
    expect(workingState([asked!, task('cancelled'), step!, steer!], true)).toBeNull()
    expect(workingState([asked!, task('running'), step!, steer!], true)).not.toBeNull()
  })

  it('leaves out the task of a plain reply unless it needs attention', () => {
    const task = (state: string, extra = {}) => ({ kind: 'task', key: 'task-1', task: { id: 1, action: 'reply', state, progress: null, result_text: null, result_refs: [], ...extra } }) as unknown as TimelineRow
    const shown = (row: TimelineRow) => visibleRows([row]).length === 1

    expect(['running', 'awaiting_approval', 'completed'].some((state) => shown(task(state)))).toBe(false)
    expect(['paused', 'failed', 'cancelled'].every((state) => shown(task(state)))).toBe(true)
    expect(shown(task('running', { action: 'scan' }))).toBe(true)
    expect(shown(task('completed', { progress: { plan: [{ title: 'Read', state: 'done' }] } }))).toBe(true)
  })

  it('formats the elapsed time', () => {
    const start = '2026-11-28T10:00:00Z'

    expect(elapsedLabel(start, Date.parse(start) + 12_000)).toBe('12s')
    expect(elapsedLabel(start, Date.parse(start) + 185_000)).toBe('3m 05s')
    expect(elapsedLabel(null, 0)).toBe('')
  })
})
