/**
 * Pure helpers of the workflow editor: a workflow is a list of steps
 * that run top to bottom, each taking its inputs from earlier steps.
 * Inputs connect themselves: a new step reads from the nearest earlier
 * step that gives what it needs, a step placed between two others passes
 * its result on, and a removed or moved step hands its place to the next
 * match. The backend checks the definition again; these keep the editor
 * from offering what it would refuse.
 */

import type { NodeSpec, WorkflowProblem, WorkflowStep, WorkflowTrigger } from '@/api/workflowTypes'

export type Nodes = Record<string, NodeSpec>

export interface Source {
  value: string
  label: string
}

/**
 * Whether `source.output` may feed `target.input`: the source is an
 * earlier step and the types match.
 */
export function canConnect(steps: WorkflowStep[], nodes: Nodes, source: string, output: string, target: string, input: string): boolean {
  const from = steps.findIndex((step) => step.id === source)
  const to = steps.findIndex((step) => step.id === target)

  if (from < 0 || to < 0 || from >= to) {
    return false
  }

  const out = nodes[steps[from]!.kind]?.outputs.find((port) => port.name === output)
  const into = nodes[steps[to]!.kind]?.inputs.find((port) => port.name === input)

  return Boolean(out && into && out.type === into.type)
}

/**
 * Everything an input may read from, nearest step first.
 */
export function sources(steps: WorkflowStep[], nodes: Nodes, target: string, input: string): Source[] {
  const at = steps.findIndex((step) => step.id === target)

  return steps.slice(0, Math.max(0, at)).reverse().flatMap((step, back) => (nodes[step.kind]?.outputs ?? [])
    .filter((port) => canConnect(steps, nodes, step.id, port.name, target, input))
    .map((port) => ({ value: `${step.id}.${port.name}`, label: `${at - back}. ${nodes[step.kind]!.title}` })))
}

export function freshId(steps: WorkflowStep[], kind: string): string {
  const stem = (kind.split('.').pop() ?? 'step').replace(/[^a-z0-9]/g, '').slice(0, 20) || 'step'
  const taken = new Set(steps.map((step) => step.id))

  if (!taken.has(stem)) {
    return stem
  }

  let index = 2

  while (taken.has(`${stem}${index}`)) {
    index += 1
  }

  return `${stem}${index}`
}

/**
 * Reconnect inputs that point at a step that is gone or now runs later,
 * to the nearest earlier match. Inputs left empty on purpose stay empty.
 */
export function reconnect(steps: WorkflowStep[], nodes: Nodes): WorkflowStep[] {
  return steps.map((step) => {
    const inputs = Object.entries(step.inputs ?? {}).flatMap(([input, source]) => {
      const [from, output] = source.split('.', 2)

      if (canConnect(steps, nodes, from ?? '', output ?? '', step.id, input)) {
        return [[input, source]]
      }

      const nearest = sources(steps, nodes, step.id, input)[0]

      return nearest ? [[input, nearest.value]] : []
    })

    return { ...step, inputs: Object.fromEntries(inputs) }
  })
}

/**
 * Add a step at a place in the list, connected to what comes before it.
 * When it gives the same kind of result it takes, the steps after it
 * that read the same source read from it instead.
 */
export function insertStep(steps: WorkflowStep[], nodes: Nodes, kind: string, at: number): { steps: WorkflowStep[]; id: string } {
  const id = freshId(steps, kind)
  const next = [...steps.slice(0, at), { id, kind } as WorkflowStep, ...steps.slice(at)]
  const spec = nodes[kind]

  const inputs = Object.fromEntries((spec?.inputs ?? []).flatMap((port) => {
    const nearest = sources(next, nodes, id, port.name)[0]

    return nearest ? [[port.name, nearest.value]] : []
  }))

  const passed = new Map((spec?.inputs ?? []).flatMap((port) => {
    const output = spec?.outputs.find((item) => item.type === port.type)

    return output && inputs[port.name] ? [[inputs[port.name]!, `${id}.${output.name}`] as const] : []
  }))

  return {
    id,
    steps: next.map((step, index) => {
      if (index === at) {
        return { ...step, inputs }
      }

      if (index < at || !passed.size) {
        return step
      }

      return { ...step, inputs: Object.fromEntries(Object.entries(step.inputs ?? {}).map(([input, source]) => [input, passed.get(source) ?? source])) }
    }),
  }
}

export function withoutStep(steps: WorkflowStep[], nodes: Nodes, id: string): WorkflowStep[] {
  return reconnect(steps.filter((step) => step.id !== id), nodes)
}

/**
 * Move a step to another place in the list.
 */
export function moveStep(steps: WorkflowStep[], nodes: Nodes, id: string, to: number): WorkflowStep[] {
  const from = steps.findIndex((step) => step.id === id)

  if (from < 0) {
    return steps
  }

  const rest = steps.filter((step) => step.id !== id)
  const at = Math.max(0, Math.min(to, rest.length))

  return at === from ? steps : reconnect([...rest.slice(0, at), steps[from]!, ...rest.slice(at)], nodes)
}

function words(value: unknown): string {
  return (Array.isArray(value) ? value : [value]).map((item) => String(item).replace(/_/g, ' ')).join(', ')
}

/**
 * What a step does with its settings, as a plain sentence; the node's
 * title for a kind it has no words for.
 */
export function stepSentence(step: WorkflowStep, title = step.kind): string {
  const params = step.params ?? {}
  const list = (name: string): string => (Array.isArray(params[name]) ? words(params[name]).replace(/, ([^,]*)$/, ' and $1') : '')
  const search = params.search ? ` that mention “${String(params.search)}”` : ''

  switch (step.kind) {
    case 'findings.select':
      return `Take ${list('statuses') || list('severities') ? `the ${[list('statuses'), list('severities')].filter(Boolean).join(', ')} findings` : 'all findings'}${search}`
    case 'findings.minimum':
      return `Keep only ${words(params.minimum ?? 'medium')}${params.minimum === 'critical' ? '' : ' and above'}`
    case 'findings.set_status':
      return params.status ? `Mark them as ${words(params.status)}` : title
    case 'findings.summarize':
      return 'Count them by severity'
    case 'report.create':
      return params.title ? `Write the report draft “${String(params.title)}”` : 'Write a report draft'
    case 'scan.start':
      return params.target ? `Scan ${String(params.target)}` : title
    case 'notify':
      return params.title ? `Notify you: “${String(params.title)}”` : 'Notify you'
    default:
      return title
  }
}

const EVENTS: Record<string, string> = {
  'scan.completed':  'When a scan finishes',
  'finding.created': 'When a finding is created',
}

const INTERVALS: Record<number, string> = { 60: 'hour', 360: '6 hours', 720: '12 hours', 1440: 'day', 10080: 'week' }

/**
 * What starts a workflow, in words.
 */
export function triggerLabel(trigger: WorkflowTrigger): string {
  if (trigger.kind === 'manual') {
    return 'When you run it'
  }

  if (trigger.kind === 'event') {
    return EVENTS[trigger.event ?? ''] ?? `On ${trigger.event}`
  }

  const minutes = trigger.every_minutes ?? 1440

  return `Every ${INTERVALS[minutes] ?? `${minutes} minutes`}`
}

/**
 * The problems of one step, or those of the workflow itself (null).
 */
export function problemsOf(problems: WorkflowProblem[], step: string | null): WorkflowProblem[] {
  return problems.filter((item) => item.step === step)
}
