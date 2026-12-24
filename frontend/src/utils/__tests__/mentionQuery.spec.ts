import { describe, expect, it } from 'vitest'
import { toolIcon, toolLabel, toolTarget } from '@/utils/agent/tools'
import { mentionQueryAt } from '@/utils/mentionQuery'

const at = (text: string) => mentionQueryAt(text, text.length)

describe('calling an agent from the composer', () => {
  it('offers agents after an @ that starts a word', () => {
    expect(at('@')).toEqual({ start: 0, query: '' })
    expect(at('look, @Res')).toEqual({ start: 6, query: 'Res' })
  })

  it('leaves e-mail addresses and other lines alone', () => {
    expect(at('log in as ana@market.test')).toBeNull()
    expect(at('@Res\nnext')).toBeNull()
  })

  it('names the agent in its step, not the conversation it works in', () => {
    expect([toolLabel('agent_call'), toolIcon('agent_call'), toolTarget({ agent: 'Mira', conversation_id: 47 })]).toEqual(['Call agent', 'agent', 'Mira'])
  })
})
