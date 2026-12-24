import { describe, expect, it } from 'vitest'
import type { Message } from '@/api/bridgeTypes'
import { ledger, repliesOf } from '@/utils/agent/evidenceLedger'

function message(fields: Partial<Message>): Message {
  return {
    id: 1, conversation_id: 1, seq: 1, sender: { kind: 'provider', id: '1', name: 'Model' }, type: 'text', content: '',
    refs: [], task_id: null, delivery: 'delivered', failed_reason: null, streaming: false, share_sensitive: false, attempts: 0,
    created_at: null, delivered_at: null, failed_at: null, completed_at: null,
    ...fields,
  } as unknown as Message
}

describe('evidence ledger', () => {
  it('reads only complete agent replies that cite something', () => {
    const list = [
      message({ id: 1, content: 'See [[flow:3]]' }),
      message({ id: 2, content: 'Still writing [[flow:4]]', streaming: true }),
      message({ id: 3, content: 'No refs' }),
      message({ id: 4, content: '[[note:1]]', sender: { kind: 'user', id: 'u', name: 'You' } as Message['sender'] }),
    ]

    expect(repliesOf(list).map((item) => item.id)).toEqual([1])
  })

  it('folds citations and attachments, missing citations first', () => {
    const checked = [
      [{ kind: 'flow', id: 3, label: 'GET /login', exists: true, alias: null }, { kind: 'flow', id: 999, label: 'flow 999', exists: false, alias: null }],
      [{ kind: 'flow', id: 3, label: 'GET /login', exists: true, alias: null }],
    ] as never
    const attached = message({ sender: { kind: 'user', id: 'u', name: 'You' } as Message['sender'], refs: [{ kind: 'note', id: 5 }, { kind: 'flow', id: 3 }] as never })

    const entries = ledger(checked, [attached])

    expect(entries.map((entry) => entry.key)).toEqual(['flow:999', 'flow:3', 'note:5'])
    expect(entries[1]).toMatchObject({ cited: 2, attached: true, exists: true })
    expect(entries[2]).toMatchObject({ cited: 0, attached: true, exists: null })
  })
})
