/**
 * How each message of a conversation is shown: the user's words as a
 * quiet surface, an agent's text as Markdown, a model's reasoning as a
 * collapsible thinking block, tool calls, results and progress grouped
 * into collapsed steps (`tools.ts`), errors with what went wrong, and
 * approval requests as cards.
 */

import type { Delivery, Message, Task, TaskState } from '@/api/bridgeTypes'
import { type MessageKey, t } from '@/i18n'

export type MessageShape = 'user' | 'text' | 'reasoning' | 'activity' | 'error' | 'approval' | 'system'

const ACTIVITY_LABELS: Record<string, MessageKey> = {
  tool_call:         'agent.tools.activity.toolCall',
  tool_result:       'agent.tools.activity.toolResult',
  progress:          'agent.tools.activity.progress',
  attachment:        'agent.tools.activity.attachment',
  approval_response: 'agent.tools.activity.approvalResponse',
}

/**
 * The shape a message is drawn with.
 */
export function messageShape(message: Message): MessageShape {
  if (message.type === 'approval_response') {
    return 'activity'
  }

  if (message.sender.kind === 'user') {
    return 'user'
  }

  if (message.type === 'approval_request') {
    return 'approval'
  }

  if (message.type === 'error') {
    return 'error'
  }

  if (message.type === 'reasoning') {
    return 'reasoning'
  }

  if (message.type in ACTIVITY_LABELS) {
    return 'activity'
  }

  return message.sender.kind === 'system' ? 'system' : 'text'
}

/**
 * The collapsed line of an activity message: its label and the first
 * line of its content, shortened.
 */
export function activityLine(message: Message, limit = 140): { label: string; text: string; more: boolean } {
  const content = message.content.trim()
  const first = content.split('\n')[0] ?? ''
  const text = first.length > limit ? `${first.slice(0, limit - 1)}…` : first

  const label = ACTIVITY_LABELS[message.type]

  return { label: label ? t(label) : message.type, text, more: content.length > text.length || content.includes('\n') }
}

/**
 * The quiet delivery note under a user message; nothing once delivered.
 */
export function deliveryLabel(delivery: Delivery, online: boolean, reason: string | null, busy = false): string | null {
  if (delivery === 'queued') {
    return online ? t(busy ? 'agent.delivery.next' : 'agent.delivery.waiting') : t('agent.delivery.queued')
  }

  if (delivery === 'failed') {
    return reason ? t('agent.delivery.failedWith', { reason: reason.replace(/_/g, ' ') }) : t('agent.delivery.failed')
  }

  return null
}

const OPEN: TaskState[] = ['queued', 'delivered', 'running', 'awaiting_approval', 'paused']

/**
 * Whether a task can still change.
 */
export function isOpenTask(task: Task): boolean {
  return OPEN.includes(task.state)
}

const TASK_LABELS: Record<TaskState, MessageKey> = {
  queued:            'agent.task.states.queued',
  delivered:         'agent.task.states.delivered',
  running:           'agent.task.states.running',
  awaiting_approval: 'agent.task.states.awaitingApproval',
  paused:            'agent.task.states.paused',
  completed:         'agent.task.states.completed',
  failed:            'agent.task.states.failed',
  cancelled:         'agent.task.states.cancelled',
  expired:           'agent.task.states.expired',
}

/**
 * A task's state and progress in one line ("Running · 40% · reading");
 * a finished task shows only its state (its last progress is stale).
 */
export function taskLine(task: Task): string {
  const parts = [t(TASK_LABELS[task.state])]
  const percent = task.progress?.percent

  if (typeof percent === 'number' && task.state === 'running') {
    parts.push(`${Math.round(percent)}%`)
  }

  const text = task.state === 'failed' ? task.error?.message ?? task.error?.code : isOpenTask(task) ? task.progress?.text : null

  if (text) {
    parts.push(text)
  }

  return parts.join(' · ')
}
