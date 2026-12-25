/**
 * The agents a conversation can call (`docs/agents/team.md`).
 */

export type Duty = 'researcher' | 'verifier'

export interface TeamAgentInput {
  name:        string
  duty:        Duty
  about:       string
  prompt:      string
  icon:        string
  skills:      string[]
  access:      'read' | 'test'
  provider_id: number | null
  model:       string | null
  enabled:     boolean
}

export interface TeamAgent extends TeamAgentInput {
  id:  number
  key: string | null
}
