import { describe, expect, it } from 'vitest'
import type { Message, Task } from '@/api/bridgeTypes'
import { approvalChange } from '@/utils/agent/approvals'
import { messageShape } from '@/utils/agent/activity'
import type { TimelineRow } from '@/utils/agent/timeline'
import { duration, parseCall, parseResult, toolLabel, toolSteps, toolSummary, toolTarget } from '@/utils/agent/tools'
import { threadTurns } from '@/utils/agent/turns'

function message(id: number, type: Message['type'], content: string, extra: Partial<Message> = {}): Message {
  return {
    id, seq: id, conversation_id: 1, sender: { kind: 'provider', agent_id: 'agt_1' }, type, content,
    refs: [], task_id: null, delivery: 'delivered', failed_reason: null, streaming: false, attempts: 0,
    created_at: '2026-11-28T10:00:00', delivered_at: null, failed_at: null, completed_at: `2026-11-28T10:00:0${id % 10}.000`, ...extra,
  }
}

function row(item: Message): TimelineRow {
  return { kind: 'message', key: `message-${item.id}`, message: item }
}

describe('tool names and targets', () => {
  it('names tools in words', () => {
    expect(toolLabel('workspace_get')).toBe('Read research')
    expect(toolLabel('note_list')).toBe('List notes')
    expect(toolLabel('flow_search')).toBe('Search requests')
    expect(toolLabel('finding_create')).toBe('Create finding')
    expect(toolLabel('bridge_reply')).toBe('bridge reply')
  })

  it('shortens the target from ids first, then queries and names', () => {
    expect(toolTarget({ limit: 20, flow_id: 812 })).toBe('request #812')
    expect(toolTarget({ target_id: 1, url: 'http://127.0.0.1:8099' })).toBe('http://127.0.0.1:8099')
    expect(toolTarget({ query: 'host:example.test' })).toBe('host:example.test')
    expect(toolTarget({ limit: 20 })).toBe('')
    expect(toolTarget(null)).toBe('')
  })

  it('parses the provider runtime wire shapes', () => {
    expect(parseCall('note_list {"limit":20}')).toEqual({ name: 'note_list', args: { limit: 20 }, raw: '{"limit":20}' })
    expect(parseCall('free text call').args).toBeNull()
    expect(parseResult('workspace_get → ok\n{"id":2}')).toEqual({ name: 'workspace_get', state: 'ok', body: '{"id":2}' })
    expect(parseResult('plain result').state).toBe('ok')
  })

  it('formats durations shortly', () => {
    expect(duration(240)).toBe('240 ms')
    expect(duration(1400)).toBe('1.4 s')
    expect(duration(null)).toBe('')
  })
})

describe('tool steps', () => {
  it('pairs each call with its result, with status and duration', () => {
    const steps = toolSteps([
      message(1, 'tool_call', 'workspace_get {}'),
      message(2, 'tool_call', 'flow_get {"flow_id":812}'),
      message(3, 'tool_result', 'workspace_get → ok\n{"id":2}'),
      message(5, 'tool_result', 'flow_get → denied\n{"error":{}}'),
    ], false)

    expect(steps.map((step) => [step.label, step.target, step.status])).toEqual([['Read research', '', 'ok'], ['Read request', 'request #812', 'denied']])
    expect(steps[0]!.durationMs).toBe(2000)
    expect(steps[1]!.result).toBe('{"error":{}}')
  })

  it('shows a call without a result as running only while live', () => {
    const calls = [message(1, 'tool_call', 'note_list {}')]

    expect(toolSteps(calls, true)[0]!.status).toBe('running')
    expect(toolSteps(calls, false)[0]!.status).toBe('idle')
    expect(toolSummary(toolSteps(calls, true))).toEqual({ text: 'List notes', running: true, failed: 0 })
  })

  it('summarises a finished group', () => {
    const steps = toolSteps([
      message(1, 'tool_call', 'workspace_get {}'), message(2, 'tool_result', 'workspace_get → ok\n{}'),
      message(3, 'tool_call', 'note_get {"note_id":4}'), message(4, 'tool_result', 'note_get → not_found\n{}'),
    ], false)

    expect(toolSummary(steps).text).toBe('Used 2 tools · 1 failed')
  })
})

describe('turns', () => {
  it('groups consecutive activity of an agent turn and splits turns by speaker', () => {
    const user = message(1, 'text', 'hi', { sender: { kind: 'user', agent_id: null } as Message['sender'] })
    const rows = [row(user), row(message(2, 'reasoning', 'thinking')), row(message(3, 'tool_call', 'workspace_get {}')), row(message(4, 'tool_result', 'workspace_get → ok\n{}')), row(message(5, 'text', 'done'))]
    const turns = threadTurns(rows)

    expect(turns.map((turn) => turn.speaker)).toEqual(['user', 'agent'])
    expect(turns[1]!.items.map((item) => item.kind)).toEqual(['message', 'tools', 'message'])
    expect(turns[1]!.items[1]!.kind === 'tools' && turns[1]!.items[1]!.live).toBe(false)
    expect(messageShape(message(2, 'reasoning', ''))).toBe('reasoning')
  })

  it('keeps the last tool group live behind an approval or an open task', () => {
    const task = { kind: 'task', key: 'task-1', task: { id: 1, state: 'running', created_at: null } as unknown as Task } as TimelineRow
    const turns = threadTurns([row(message(1, 'tool_call', 'workspace_update {}')), row(message(2, 'approval_request', 'asks')), task])

    expect(turns[0]!.items[0]!.kind === 'tools' && turns[0]!.items[0]!.live).toBe(true)
  })
})

describe('approval change', () => {
  it('extracts the call arguments of a provider request', () => {
    expect(approvalChange('Local asks to run target_create with {"name":"x"}')).toEqual({ args: '{"name":"x"}', text: null })
    expect(approvalChange('Wants to rescan the host')).toEqual({ args: null, text: 'Wants to rescan the host' })
    expect(approvalChange(null)).toEqual({ args: null, text: null })
  })
})

describe('approvals inside a tool group', () => {
  it('keeps a call and its result in one group across the approval card', () => {
    const turns = threadTurns([
      row(message(1, 'tool_call', 'workspace_update {"scope_in":["a.test"]}')),
      row(message(2, 'approval_request', 'asks')),
      row(message(3, 'approval_response', 'approved')),
      row(message(4, 'tool_result', 'workspace_update → ok\n{}')),
    ])
    const items = turns[0]!.items

    expect(items.map((item) => item.kind)).toEqual(['tools', 'message'])
    expect(items[0]!.kind === 'tools' && toolSteps(items[0]!.messages, false).map((step) => [step.label, step.status])).toEqual([['Update research', 'ok'], ['Decision', 'ok']])
  })
})
