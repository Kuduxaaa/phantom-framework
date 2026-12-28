/**
 * Autopilot runs of the active workspace and the one that is open. The
 * backend owns every run; `autopilot.updated` keeps summaries current and
 * reloads the open run whenever its timeline moves.
 */

import { defineStore } from 'pinia'
import { ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { autopilotApi } from '@/api/resources'
import type { AutopilotRun } from '@/api/autopilotTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

export const useAutopilotStore = defineStore('autopilot', () => {
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const items = ref<AutopilotRun[]>([])
  const current = ref<AutopilotRun | null>(null)
  const openId = ref<number | null>(null)
  const ready = ref<boolean>(false)

  async function load(): Promise<void> {
    if (!workspace.ready) {
      return
    }

    try {
      items.value = await autopilotApi.list()
    } catch (error) {
      ui.fail(error)
    } finally {
      ready.value = true
    }
  }

  function upsert(run: AutopilotRun): void {
    items.value = items.value.some((item) => item.id === run.id)
      ? items.value.map((item) => (item.id === run.id ? run : item))
      : [run, ...items.value]

    if (current.value?.id === run.id) {
      current.value = run
    }
  }

  function forget(id: number): void {
    items.value = items.value.filter((item) => item.id !== id)

    if (current.value?.id === id) {
      current.value = null
    }
  }

  /**
   * Open a run, or none; a run asked for while another loads wins.
   */
  async function open(id: number | null): Promise<void> {
    openId.value = id

    if (current.value?.id !== id) {
      current.value = null
    }

    if (id !== null) {
      const run = await autopilotApi.get(id)

      if (openId.value === id) {
        current.value = run
      }
    }
  }

  async function start(targetId: number, url?: string, goal?: string, unattended = true): Promise<AutopilotRun> {
    const run = await autopilotApi.start({ target_id: targetId, url, goal: goal || undefined, unattended })

    upsert(run)

    return run
  }

  async function redirect(id: number, goal: string | null): Promise<void> {
    upsert(await autopilotApi.redirect(id, goal))
  }

  async function pause(id: number): Promise<void> {
    upsert(await autopilotApi.pause(id))
  }

  async function resume(id: number): Promise<void> {
    upsert(await autopilotApi.resume(id))
  }

  async function stop(id: number): Promise<void> {
    upsert(await autopilotApi.stop(id))
  }

  async function remove(id: number): Promise<void> {
    await autopilotApi.remove(id)
    forget(id)
  }

  realtime.on('autopilot.updated', (message) => {
    upsert(message.data as AutopilotRun)
  })

  realtime.on('autopilot.deleted', (message) => {
    forget((message.data as { id: number }).id)
  })

  watch(() => workspace.ready, () => {
    items.value = []
    current.value = null
    ready.value = false
    void load()
  }, { immediate: true })

  return { items, current, ready, open, start, redirect, pause, resume, stop, remove }
})
