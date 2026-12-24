/**
 * Browser sessions and their steps (`docs/guides/research-browser.md`).
 */

export interface BrowserSeat {
  name:       string
  isolated:   boolean
  profile_id: number | null
  holder:     'agent' | 'user' | null
  by:         string | null
  live:       boolean
  busy:       boolean
  url:        string | null
}

export interface BrowserDrive {
  running:  boolean
  windowed: boolean
  sessions: BrowserSeat[]
}

export interface StepRequest {
  method:   string
  url:      string
  kind:     string
  status:   number | null
  flow_id?: number
  held?:    boolean
  blocked?: string
  error?:   string
}

export interface BrowserStep {
  id:          number
  session:     string
  actor:       'agent' | 'user'
  agent_label: string | null
  action:      string
  target:      string | null
  url:         string | null
  title:       string | null
  status:      'done' | 'held' | 'failed'
  note:        string | null
  requests:    StepRequest[]
  console:     { level: string; text: string }[]
  dialogs:     { type: string; message: string; url?: string }[]
  proof:       string | null
  picture:     boolean
  duration_ms: number
  created_at:  string | null
}

export interface BrowserResult {
  step: BrowserStep
  page: Record<string, unknown> | null
}

export type BrowserAction = 'click' | 'fill' | 'select' | 'press' | 'hover' | 'scroll' | 'back' | 'forward' | 'reload' | 'wait'

export interface BrowserInputEvent {
  kind:  'click' | 'text' | 'key' | 'scroll' | 'back' | 'forward' | 'reload'
  x?:    number
  y?:    number
  text?: string
  dy?:   number
}

export interface BrowserEvidence {
  finding_id:      number
  file:            { id: number; name: string } | null
  linked_flow_ids: number[]
}

export interface BrowserProof {
  proven:  boolean
  message: string
  step:    BrowserStep
}
