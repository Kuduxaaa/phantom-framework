import { describe, expect, it } from 'vitest'
import type { Approval } from '@/api/bridgeTypes'
import { approvalCard, expiresIn, grantLabel } from '@/utils/agent/approvals'
import { createPending, failPending, retryPending } from '@/utils/agent/outbox'
import { describeRef, flowSummary, refIcon, type RefSources } from '@/utils/agent/refDescribe'
import { bridgeKind, dedupeRefs, mentionedRefs, messageRefs, noteKind, plainMentions, refLabel } from '@/utils/agent/refs'
import { timeline, titleFrom } from '@/utils/agent/timeline'

describe('reference chips', () => {
  it('parses mentions outside code into Bridge references', () => {
    const text = 'Look at [[flow:812]] and [[finding:3|Stored XSS]], not `[[note:9]]`\n```\n[[flow:1]]\n```'

    expect(mentionedRefs(text)).toEqual([
      { kind: 'flow', id: 812 },
      { kind: 'finding', id: 3, label: 'Stored XSS' },
    ])
  })

  it('renders mentions as plain words for text without chips', () => {
    expect(plainMentions('Confirmed on [[target:1]] via [[finding:3|Stored XSS]].')).toBe('Confirmed on Target via Stored XSS.')
    expect(plainMentions('No mentions here.')).toBe('No mentions here.')
    expect(plainMentions('[[nonsense:1]] stays')).toBe('[[nonsense:1]] stays')
  })

  it('maps note link kinds to Bridge kinds and back', () => {
    expect(bridgeKind('payloads')).toBe('payload_collection')
    expect(bridgeKind('repeater')).toBe('repeater_tab')
    expect(bridgeKind('report_section')).toBe('report_section')
    expect(bridgeKind('nonsense')).toBeNull()
    expect(noteKind({ kind: 'repeater_tab', id: 4 })).toBe('repeater')
    expect(noteKind({ kind: 'report', id: 4 })).toBeNull()
  })

  it('sends chips then mentions, bare and without duplicates', () => {
    const refs = messageRefs([{ kind: 'flow', id: 812, label: 'GET /users' }], 'see [[flow:812]] and [[note:2]]')

    expect(refs).toEqual([{ kind: 'flow', id: 812 }, { kind: 'note', id: 2 }])
    expect(dedupeRefs(Array.from({ length: 80 }, (_, id) => ({ kind: 'flow' as const, id }))).length).toBe(50)
    expect(refLabel({ kind: 'report_section', id: 5 })).toBe('Section #5')
  })
})

describe('idempotency key reuse on retry', () => {
  it('keeps the key of a send across failure and retry', () => {
    let calls = 0
    const pending = createPending(3, 'hello', [], () => `key-${++calls}`)
    const failed = failPending(pending, 'Cannot reach the Phantom backend')
    const again = retryPending(failed)

    expect(calls).toBe(1)
    expect(failed.state).toBe('error')
    expect(again).toMatchObject({ key: 'key-1', localId: pending.localId, state: 'sending', error: null })
    expect(createPending(3, 'other', []).key).not.toBe(createPending(3, 'other', []).key)
  })
})

describe('approval cards', () => {
  const approval: Approval = {
    id: 2, conversation_id: 3, task_id: 7, message_id: 44, requested_by: { kind: 'agent', agent_id: 'agt_1' },
    operation: 'Replay request #812 with a modified token', resources: [{ kind: 'flow', id: 812 }], grant: 'testing.execute',
    reason: ' check the session ', state: 'pending', expires_at: '2026-11-28T10:30:00Z', decided_at: null, decided_by: null,
    note: null, created_at: '2026-11-28T10:00:00Z',
  }

  it('maps a pending request to an actionable card', () => {
    const card = approvalCard(approval, Date.parse('2026-11-28T10:10:00Z'))

    expect(card).toMatchObject({ actionable: true, grant: 'Active testing · run', reason: 'check the session', stateLabel: 'Waiting for you', expires: 'expires in 20 min' })
    expect(card.resources).toEqual([{ kind: 'flow', id: 812 }])
  })

  it('maps a decided request to a record', () => {
    const card = approvalCard({ ...approval, state: 'denied', note: 'no' }, Date.parse('2026-11-28T10:10:00Z'))

    expect(card).toMatchObject({ actionable: false, stateLabel: 'Denied', expires: null, note: 'no' })
    expect(grantLabel(null)).toBeNull()
    expect(expiresIn('2026-11-28T10:00:30Z', Date.parse('2026-11-28T10:00:00Z'))).toBe('expires in 30 s')
  })
})

describe('timeline', () => {
  it('places tasks after the messages written before them, then pending sends', () => {
    const base = { conversation_id: 1, sender: { kind: 'user' as const, agent_id: null }, type: 'text' as const, refs: [], task_id: null, delivery: 'delivered' as const, failed_reason: null, streaming: false, attempts: 0, delivered_at: null, failed_at: null, completed_at: null }
    const messages = [{ ...base, id: 1, seq: 1, content: 'a', created_at: '2026-11-28T10:00:00Z' }, { ...base, id: 2, seq: 2, content: 'b', created_at: '2026-11-28T10:02:00Z' }]
    const task = { id: 9, created_at: '2026-11-28T10:01:00Z' } as never
    const rows = timeline(messages, [task], [createPending(1, 'c', [])])

    expect(rows.map((row) => row.kind)).toEqual(['message', 'task', 'message', 'pending'])
    expect(titleFrom('> **Why** does [[flow:812|GET /a]] fail?\nmore')).toBe('Why does GET /a fail?')
  })
})

describe('reference descriptions', () => {
  const sources: RefSources = {
    flows:    [{ id: 719, method: 'get', host: 'chatgpt.com', path: '/backend-api/celsius/ws/user?x=1' }, { id: 2, method: 'POST', host: 'a.test', path: '/' }],
    notes:    [{ id: 4, title: 'Login notes ' }],
    findings: [{ id: 9, title: 'IDOR on /orders' }],
    targets:  [{ id: 3, identifier: '*.example.com' }],
  }

  it('describes requests in a few words', () => {
    expect(flowSummary(sources.flows[0]!)).toBe('GET chatgpt.com/backend-api/…')
    expect(flowSummary(sources.flows[1]!)).toBe('POST a.test')
    expect(flowSummary({ id: 5, method: 'GET', host: 'a.test', path: '/login' })).toBe('GET a.test/login')
  })

  it('prefers the chip label, then what this window holds, else nothing', () => {
    expect(describeRef({ kind: 'flow', id: 719, label: 'my label' }, sources)).toBe('my label')
    expect(describeRef({ kind: 'flow', id: 719 }, sources)).toBe('GET chatgpt.com/backend-api/…')
    expect(describeRef({ kind: 'note', id: 4 }, sources)).toBe('Login notes')
    expect(describeRef({ kind: 'finding', id: '9' }, sources)).toBe('IDOR on /orders')
    expect(describeRef({ kind: 'target', id: 3 }, sources)).toBe('*.example.com')
    expect(describeRef({ kind: 'flow', id: 1 }, sources)).toBeNull()
    expect(describeRef({ kind: 'scan', id: 1 }, sources)).toBeNull()
  })

  it('gives every kind an icon', () => {
    expect(refIcon('flow')).toBe('proxy')
    expect(refIcon('note')).toBe('note')
    expect(refIcon('view')).toBe('dot')
  })
})
