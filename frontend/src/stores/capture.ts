/**
 * Capture settings, retention policy and the active workspace's storage
 * statistics, shared by the Proxy settings cards.
 *
 * The backend owns everything here: every change is a full PUT and the
 * response replaces the local copy. Counters and statistics refresh on
 * new traffic, imports and prunes.
 */

import { defineStore } from 'pinia'
import { ref } from 'vue'
import { realtime } from '@/api/realtime'
import { captureApi } from '@/api/resources'
import type {
  CaptureCounters, CaptureSettings, CaptureSettingsInput, FlowStats, PruneResult, RetentionPolicy, RetentionSettings,
} from '@/api/captureTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { captureInput } from '@/utils/captureLimits'

const REFRESH_MS = 3000

export const useCaptureStore = defineStore('capture', () => {
  const ui = useUiStore()
  const workspace = useWorkspaceStore()

  const settings = ref<CaptureSettings | null>(null)
  const counters = ref<CaptureCounters | null>(null)
  const retention = ref<RetentionSettings | null>(null)
  const stats = ref<FlowStats | null>(null)
  const loadError = ref<string | null>(null)
  const saving = ref<boolean>(false)

  let pending: number | null = null

  async function load(): Promise<void> {
    try {
      const [capture, policy] = await Promise.all([captureApi.settings(), captureApi.retention()])

      settings.value = capture
      counters.value = capture.counters
      retention.value = policy
      loadError.value = null
    } catch (error) {
      loadError.value = error instanceof Error ? error.message : String(error)
    }

    await loadStats()
  }

  async function loadStats(): Promise<void> {
    if (!workspace.ready) {
      stats.value = null

      return
    }

    try {
      stats.value = await captureApi.stats()
    } catch {
      stats.value = null
    }
  }

  /**
   * Re-read the live counters only, so settings being edited are never
   * replaced. Skipped traffic emits no event, so the settings page polls
   * this while it is open.
   */
  async function refreshCounters(): Promise<void> {
    try {
      counters.value = (await captureApi.settings()).counters
    } catch {
      return
    }
  }

  /**
   * Refresh counters and statistics shortly after activity, at most once
   * per interval, so a busy proxy does not flood the backend.
   */
  function refreshSoon(): void {
    if (pending !== null) {
      return
    }

    pending = window.setTimeout(async () => {
      pending = null

      await refreshCounters()
      await loadStats()
    }, REFRESH_MS)
  }

  async function saveCapture(change: Partial<CaptureSettingsInput>, message: string): Promise<boolean> {
    if (!settings.value) {
      return false
    }

    saving.value = true

    try {
      settings.value = await captureApi.save(captureInput(settings.value, change))
      counters.value = settings.value.counters
      ui.notify(message)

      return true
    } catch (error) {
      ui.fail(error)

      return false
    } finally {
      saving.value = false
    }
  }

  async function saveRetention(policy: RetentionPolicy, message: string): Promise<boolean> {
    saving.value = true

    try {
      retention.value = await captureApi.saveRetention(policy)
      ui.notify(message)

      return true
    } catch (error) {
      ui.fail(error)

      return false
    } finally {
      saving.value = false
    }
  }

  async function prune(dryRun: boolean, policy?: RetentionPolicy): Promise<PruneResult | null> {
    if (!workspace.ready) {
      return null
    }

    try {
      const limits = policy
        ? { max_flows: policy.max_flows, max_body_bytes: policy.max_body_bytes, max_age_days: policy.max_age_days, include_annotated: policy.include_annotated }
        : undefined

      const result = await captureApi.prune(dryRun, limits)

      if (!dryRun) {
        await loadStats()
      }

      return result
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  realtime.on('proxy.flow', refreshSoon)
  realtime.on('proxy.imported', () => void loadStats())
  realtime.on('proxy.pruned', () => void loadStats())
  realtime.on('proxy.cleared', () => void loadStats())

  return {
    settings, counters, retention, stats, loadError, saving,
    load, loadStats, refreshCounters, saveCapture, saveRetention, prune,
  }
})
