/**
 * Governed workflows (`docs/guides/workflows.md`).
 */

export type PortType = 'findings' | 'count' | 'text' | 'report' | 'scan'

export interface NodePort {
  name:      string
  type:      PortType
  optional?: boolean
}

export interface ParamSchema {
  type?:        string
  enum?:        string[]
  items?:       { $ref?: string; enum?: string[] }
  $ref?:        string
  default?:     unknown
  minimum?:     number
  maximum?:     number
  maxLength?:   number
  anyOf?:       ParamSchema[]
  title?:       string
}

export interface NodeSpec {
  kind:        string
  title:       string
  category:    'ingest' | 'classify' | 'analyze' | 'report' | 'notify' | 'active'
  description: string
  inputs:      NodePort[]
  outputs:     NodePort[]
  params:      { properties?: Record<string, ParamSchema>; required?: string[]; $defs?: Record<string, ParamSchema> }
  writes:      boolean
  risk:        'safe' | 'approval'
  attended:    boolean
}

export interface WorkflowStep {
  id:       string
  kind:     string
  params?:  Record<string, unknown>
  inputs?:  Record<string, string>
  retries?: number
  x?:       number
  y?:       number
}

export interface WorkflowTrigger {
  kind:           'manual' | 'schedule' | 'event'
  every_minutes?: number
  event?:         string
}

export interface WorkflowProblem {
  step:    string | null
  field:   string
  message: string
}

export interface Workflow {
  id:          number
  name:        string
  description: string | null
  enabled:     boolean
  version:     number
  steps:       WorkflowStep[]
  triggers:    WorkflowTrigger[]
  template:    string | null
  problems:    WorkflowProblem[]
  created_at:  string
  updated_at:  string
}

export interface WorkflowVersion {
  version:    number
  steps:      WorkflowStep[]
  triggers:   WorkflowTrigger[]
  created_at: string
}

export type RunStatus = 'queued' | 'running' | 'awaiting_approval' | 'succeeded' | 'failed' | 'cancelled'

export interface StepState {
  status:    'succeeded' | 'failed' | 'awaiting_approval' | 'approved'
  attempts?: number
  outputs?:  Record<string, unknown>
  error?:    string
}

export interface WorkflowRun {
  id:          number
  workflow_id: number
  version:     number
  trigger:     'manual' | 'schedule' | 'event'
  dry_run:     boolean
  status:      RunStatus
  state:       Record<string, StepState>
  log:         { at: string; level: 'info' | 'warning' | 'error'; step: string | null; message: string }[]
  error:       string | null
  created_at:  string
  started_at:  string | null
  finished_at: string | null
}

export interface WorkflowTemplate {
  key:          string
  name:         string
  description:  string
  capabilities: string[]
  provenance:   string
  requires:     string[]
  steps:        WorkflowStep[]
  triggers:     WorkflowTrigger[]
}

export interface WorkflowWrite {
  name:         string
  description?: string | null
  steps:        WorkflowStep[]
  triggers?:    WorkflowTrigger[]
  enabled?:     boolean
}
