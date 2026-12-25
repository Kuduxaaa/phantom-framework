/**
 * Tasks and approval requests of the active workspace's conversations: the
 * progress rows and approval cards of the Agent page and panel. Only the
 * user decides approvals and pauses or resumes tasks; cancelling is the
 * Stop control. `bridge.task` and `bridge.approval` keep them current.
 */

import { defineStore } from 'pinia'
import { ref, watch } from 'vue'
import { bridgeApi } from '@/api/resources'
import { realtime } from '@/api/realtime'
import type { Approval, Task } from '@/api/bridgeTypes'
import { isOpenTask } from '@/utils/agent/activity'
import { useUiStore } from './ui'
import { useWorkspaceStore } from './workspace'

export const useAgentWorkStore = defineStore('agentWork', () => {
  const tasks = ref<Task[]>([])
  const approvals = ref<Approval[]>([])
  const standing = ref<string[]>([])
  const loaded = ref<boolean>(false)

  let wanted = false
  let standingOf: number | null = null

  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  /**
   * Read the workspace's tasks and approval requests.
   */
  async function load(): Promise<void> {
    wanted = true

    if (!workspace.ready) {
      return
    }

    try {
      const [nextTasks, nextApprovals] = await Promise.all([bridgeApi.tasks(), bridgeApi.approvals()])

      tasks.value = nextTasks
      approvals.value = nextApprovals
      loaded.value = true
    } catch (error) {
      ui.fail(error)
    }
  }

  function upsertTask(task: Task): void {
    tasks.value = [task, ...tasks.value.filter((item) => item.id !== task.id)]
  }

  function upsertApproval(approval: Approval): void {
    approvals.value = [approval, ...approvals.value.filter((item) => item.id !== approval.id)]
  }

  /**
   * The tasks of one conversation, oldest first.
   */
  function tasksOf(conversationId: number | null): Task[] {
    return tasks.value.filter((task) => task.conversation_id === conversationId).sort((left, right) => left.id - right.id)
  }

  /**
   * The open tasks of one conversation (what Stop cancels).
   */
  function openTasksOf(conversationId: number | null): Task[] {
    return tasksOf(conversationId).filter(isOpenTask)
  }

  /**
   * The approval behind an `approval_request` message.
   */
  function approvalFor(messageId: number): Approval | undefined {
    return approvals.value.find((approval) => approval.message_id === messageId)
  }

  async function act(run: () => Promise<Task>): Promise<void> {
    try {
      upsertTask(await run())
    } catch (error) {
      ui.fail(error)
    }
  }

  const cancel = (id: number) => act(() => bridgeApi.cancelTask(id))
  const pause = (id: number) => act(() => bridgeApi.pauseTask(id))
  const resume = (id: number) => act(() => bridgeApi.resumeTask(id))

  /**
   * Stop every open task of a conversation.
   */
  async function stop(conversationId: number): Promise<void> {
    await Promise.all(openTasksOf(conversationId).map((task) => cancel(task.id)))
  }

  /**
   * Read which tools the user always allows in a conversation.
   */
  async function loadStanding(conversationId: number | null): Promise<void> {
    standingOf = conversationId
    standing.value = []

    if (conversationId === null) {
      return
    }

    try {
      const rows = await bridgeApi.standing(conversationId)

      if (standingOf === conversationId) {
        standing.value = [...new Set(rows.map((row) => row.operation))]
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Approve or deny a request; `always` also approves later calls of the
   * same tool in its conversation.
   */
  async function decide(id: number, decision: 'approve' | 'deny', always = false): Promise<void> {
    try {
      const approval = await bridgeApi.decide(id, decision, always)

      upsertApproval(approval)

      if (always) {
        await loadStanding(approval.conversation_id)
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  realtime.on('bridge.task', (message) => message.data?.task && upsertTask(message.data.task as Task))
  realtime.on('bridge.approval', (message) => message.data?.approval && upsertApproval(message.data.approval as Approval))
  realtime.on('reconnected', () => loaded.value && void load())

  watch(() => workspace.ready, () => {
    const reload = wanted

    tasks.value = []
    approvals.value = []
    standing.value = []
    loaded.value = false

    if (reload) {
      void load()
    }
  })

  return { tasks, approvals, standing, loaded, loadStanding, load, tasksOf, openTasksOf, approvalFor, cancel, pause, resume, stop, decide }
})
