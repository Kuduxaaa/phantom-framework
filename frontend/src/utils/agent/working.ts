/**
 * Whether the agent of a conversation is busy with it right now, read
 * from the conversation itself: the newest message is the user's and the
 * agent has taken it (delivered), or the newest agent message is a step
 * on the way to an answer (a tool call or result, progress, finished
 * reasoning) rather than the answer. A reply that is streaming shows
 * itself, an approval waits on the user and a queued message has its own
 * note (one sent while the agent works leaves it working), so none of
 * those counts as working. Neither does a turn whose task has ended
 * (stopped between two steps, failed or done without a reply): nothing is
 * coming.
 */

import type { Message, Task } from '@/api/bridgeTypes'
import { shortDuration } from '@/i18n/format'
import { isOpenTask } from './activity'
import type { TimelineRow } from './timeline'

export interface Working {
  since: string | null
}

const STEPS = new Set<Message['type']>(['tool_call', 'tool_result', 'progress', 'reasoning'])

/**
 * Rows that say nothing about the turn before them: tasks, and what the
 * user sent that the agent has not read yet.
 */
function passed(row: TimelineRow): boolean {
  return row.kind !== 'message' || (row.message.sender.kind === 'user' && row.message.delivery === 'queued')
}

/**
 * The busy state for the rows of one conversation, or null when idle.
 */
export function workingState(rows: TimelineRow[], online: boolean): Working | null {
  if (!online) {
    return null
  }

  let index = rows.length - 1

  while (index >= 0 && passed(rows[index]!)) {
    index -= 1
  }

  const last = rows[index]

  if (!last || last.kind !== 'message') {
    return null
  }

  const message = last.message
  const tasks = rows.flatMap((row, at) => (row.kind === 'task' ? [{ task: row.task, after: at > index }] : []))
  const ended = tasks.some(({ task, after }) => after || task.id === message.task_id || Date.parse(task.completed_at ?? '') >= Date.parse(message.created_at ?? ''))

  if (ended && !tasks.some(({ task }) => isOpenTask(task))) {
    return null
  }

  if (message.sender.kind === 'user') {
    return message.delivery === 'delivered' ? { since: message.delivered_at ?? message.created_at } : null
  }

  if (message.streaming) {
    return message.content ? null : { since: message.created_at }
  }

  return STEPS.has(message.type) ? { since: message.created_at } : null
}

/**
 * Whether a task is only the bookkeeping of one reply (a provider turn)
 * with nothing of its own to show: no plan, result text or references.
 */
export function isPlainReply(task: Task): boolean {
  return task.action === 'reply' && !task.progress?.plan?.length && !task.result_text && !task.result_refs.length
}

/**
 * The rows worth showing: a plain reply's task is left out while it runs
 * or waits for an approval (the Working line, the text and the approval
 * card say so), once it is done, and once an error message tells why it
 * failed. Paused and cancelled ones stay.
 */
export function visibleRows(rows: TimelineRow[]): TimelineRow[] {
  const explained = new Set(rows.flatMap((row) => (row.kind === 'message' && row.message.type === 'error' ? [row.message.task_id] : [])))

  return rows.filter((row) => row.kind !== 'task' || !isPlainReply(row.task) || !(['running', 'awaiting_approval', 'completed'].includes(row.task.state) || (row.task.state === 'failed' && explained.has(row.task.id))))
}

/**
 * How long the agent has been at it, as a short label (`12s`, `3m 05s`).
 */
export function elapsedLabel(since: string | null, now: number): string {
  const start = Date.parse(since ?? '')

  if (!start) {
    return ''
  }

  const seconds = Math.max(0, Math.floor((now - start) / 1000))

  return shortDuration(seconds)
}
