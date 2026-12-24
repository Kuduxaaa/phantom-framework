/**
 * Tool activity of a conversation as steps: each `tool_call` paired with
 * the `tool_result` that answers it, named in plain words ("Read workspace",
 * "List notes"), with a short target ("request #812"), a status and a
 * duration. Progress, attachments and decisions become plain steps.
 *
 * Wire shapes (provider runtime, `services/providers/turns/calls.py`):
 * a call is `<name> <json arguments>`, a result `<name> → <state>\n<body>`.
 * Agents over the Bridge may post free text; it is shown as is.
 */

import type { BridgeRef, Message } from '@/api/bridgeTypes'
import type { IconName } from '@/components/icons/icon-paths'
import { t, tn } from '@/i18n'
import { formatFixed, formatNumber } from '@/i18n/format'
import { activityLine } from './activity'
import { toolIcon, toolLabel, toolTarget } from './toolNames'

export { toolIcon, toolLabel, toolTarget } from './toolNames'

export type ToolStatus = 'running' | 'ok' | 'failed' | 'denied' | 'idle'

export interface ToolStep {
  key:        string
  name:       string
  label:      string
  target:     string
  icon:       IconName
  status:     ToolStatus
  state:      string | null
  args:       string
  result:     string | null
  durationMs: number | null
  refs:       BridgeRef[]
}

/**
 * A call's name and arguments (`null` when they are not JSON).
 */
export function parseCall(content: string): { name: string; args: Record<string, unknown> | null; raw: string } {
  const text = content.trim()
  const space = text.indexOf(' ')
  const name = space < 0 ? text : text.slice(0, space)
  const raw = space < 0 ? '' : text.slice(space + 1).trim()

  try {
    const value = raw ? JSON.parse(raw) : {}

    return { name, args: value && typeof value === 'object' && !Array.isArray(value) ? value : null, raw }
  } catch {
    return { name, args: null, raw }
  }
}

/**
 * A result's tool name, state and body.
 */
export function parseResult(content: string): { name: string; state: string; body: string } {
  const [head = '', ...rest] = content.split('\n')
  const match = /^(\S+)\s+→\s+(\S+)/.exec(head.trim())

  return match ? { name: match[1]!, state: match[2]!, body: rest.join('\n') } : { name: '', state: 'ok', body: content }
}

/**
 * JSON pretty-printed when it parses, the text unchanged otherwise.
 */
export function pretty(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return text
  }
}

function at(message: Message): number | null {
  const value = Date.parse(message.completed_at ?? message.created_at ?? '')

  return Number.isNaN(value) ? null : value
}

function statusOf(state: string): ToolStatus {
  return state === 'ok' ? 'ok' : state === 'denied' ? 'denied' : 'failed'
}

/**
 * The steps of consecutive activity messages.
 *
 * Args:
 *     messages: Tool calls, results and other activity, in order.
 *     live: The agent is still working here (a call without a result is
 *         running rather than left without one).
 */
export function toolSteps(messages: Message[], live: boolean): ToolStep[] {
  const steps: ToolStep[] = []
  const started = new Map<ToolStep, number | null>()

  for (const message of messages) {
    if (message.type === 'tool_call') {
      const call = parseCall(message.content)
      const step: ToolStep = {
        key:        `m${message.id}`,
        name:       call.name,
        label:      toolLabel(call.name),
        target:     toolTarget(call.args),
        icon:       toolIcon(call.name),
        status:     live ? 'running' : 'idle',
        state:      null,
        args:       call.args ? JSON.stringify(call.args, null, 2) : call.raw,
        result:     null,
        durationMs: null,
        refs:       message.refs ?? [],
      }

      steps.push(step)
      started.set(step, at(message))

      continue
    }

    if (message.type === 'tool_result') {
      const result = parseResult(message.content)
      const step = steps.find((item) => item.result === null && started.has(item) && (!result.name || item.name === result.name))

      if (step) {
        const begin = started.get(step)
        const end = at(message)

        step.status = statusOf(result.state)
        step.state = result.state
        step.result = result.body
        step.durationMs = begin !== null && begin !== undefined && end !== null ? Math.max(0, end - begin) : null
        started.delete(step)

        continue
      }

      steps.push({
        key: `m${message.id}`, name: result.name, label: toolLabel(result.name || 'result'), target: '', icon: toolIcon(result.name),
        status: statusOf(result.state), state: result.state, args: '', result: result.body, durationMs: null, refs: message.refs ?? [],
      })

      continue
    }

    const line = activityLine(message)

    steps.push({
      key: `m${message.id}`, name: message.type, label: line.label, target: line.text, icon: message.type === 'attachment' ? 'payload' : 'dot',
      status: 'ok', state: null, args: '', result: message.content.includes('\n') ? message.content : null, durationMs: null, refs: message.refs ?? [],
    })
  }

  return steps
}

/**
 * A duration in short words: "240 ms", "1.4 s", "2 min".
 */
export function duration(ms: number | null): string {
  if (ms === null) {
    return ''
  }

  if (ms < 1000) {
    return t('agent.tools.duration.ms', { n: formatNumber(Math.round(ms)) })
  }

  if (ms < 60_000) {
    return t('agent.tools.duration.s', { n: formatFixed(ms / 1000, ms < 10_000 ? 1 : 0) })
  }

  return t('agent.tools.duration.min', { n: formatNumber(Math.round(ms / 60_000)) })
}

/**
 * The collapsed summary of a group: "Used 3 tools · 1 failed", or what
 * runs now.
 */
export function toolSummary(steps: ToolStep[]): { text: string; running: boolean; failed: number } {
  const running = steps.find((step) => step.status === 'running')
  const failed = steps.filter((step) => step.status === 'failed' || step.status === 'denied').length
  const calls = steps.filter((step) => step.args || step.state !== null).length || steps.length

  if (running) {
    return { text: running.target ? t('agent.tools.running', { label: running.label, target: running.target }) : running.label, running: true, failed }
  }

  const text = tn('agent.tools.used', calls)

  return { text: failed ? tn('agent.tools.usedFailed', failed, { used: text }) : text, running: false, failed }
}
