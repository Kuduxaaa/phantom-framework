/**
 * The workspace: the one place the research lives in, made by the
 * backend and general, with no domain and an empty scope until the user
 * adds rules. Stores wait for `ready` before they read their data.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { toWorkspace } from '@/api/adapters'
import { t } from '@/i18n'
import { realtime } from '@/api/realtime'
import { systemApi, workspaceApi } from '@/api/resources'
import type { ProxyStatus, SystemInfo, Workspace as WorkspaceDto, WorkspaceInput } from '@/api/types'
import type { Workspace } from '@/types'

export const useWorkspaceStore = defineStore('workspace', () => {
  const current = ref<Workspace | null>(null)
  const loaded = ref(false)
  const error = ref<string | null>(null)
  const system = ref<SystemInfo | null>(null)

  const ready = computed<boolean>(() => current.value !== null)

  let loading: Promise<void> | null = null

  /**
   * Load the workspace; also when the backend only answers after a
   * reconnect.
   */
  function load(): Promise<void> {
    loading ??= fetchAll().finally(() => {
      loading = null
    })

    return loading
  }

  async function fetchAll(): Promise<void> {
    try {
      const [found, info] = await Promise.all([workspaceApi.get(), systemApi.info()])

      system.value = info
      error.value = null
      current.value = toWorkspace(found)
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : t('workspace.loadError')
    } finally {
      loaded.value = true
    }
  }

  async function update(input: Partial<WorkspaceInput>): Promise<Workspace> {
    const changed = toWorkspace(await workspaceApi.update(input))

    current.value = changed

    return changed
  }

  async function refresh(): Promise<void> {
    try {
      current.value = toWorkspace(await workspaceApi.get())
    } catch {
      return
    }
  }

  let refreshTimer: number | undefined

  /**
   * Refresh the workspace's statistics at most once per second while
   * events keep arriving (a scan can produce many in a burst).
   */
  function scheduleRefresh(): void {
    window.clearTimeout(refreshTimer)
    refreshTimer = window.setTimeout(() => void refresh(), 1000)
  }

  realtime.on('workspace.updated', (m) => {
    current.value = toWorkspace(m.data as WorkspaceDto)
  })

  for (const type of ['target.created', 'target.deleted', 'finding.created', 'finding.updated', 'finding.deleted', 'scan.updated']) {
    realtime.on(type, scheduleRefresh)
  }

  realtime.on('proxy.status', (m) => {
    if (system.value) {
      system.value.proxy = m.data as ProxyStatus
    }
  })

  realtime.on('reconnected', () => void load())

  return { current, ready, loaded, error, system, load, update, refresh }
})
