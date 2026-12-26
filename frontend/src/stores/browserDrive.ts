/**
 * The research browser of the active workspace: its sessions, the one on
 * screen, and the steps taken. The backend owns them; `browser.updated`
 * reloads the sessions and `browser.step` adds a step.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import type { BrowserDrive, BrowserSeat, BrowserStep } from '@/api/driveTypes'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import { realtime } from '@/api/realtime'
import { browserApi, driveApi } from '@/api/resources'
import { useProxyStore } from '@/stores/proxy'
import { useWorkspaceStore } from '@/stores/workspace'

const KEPT = 200

export const useBrowserDriveStore = defineStore('browserDrive', () => {
  const workspace = useWorkspaceStore()
  const proxy = useProxyStore()

  const drive = ref<BrowserDrive>({ running: false, windowed: true, sessions: [] })
  const steps = ref<BrowserStep[]>([])
  const chosen = ref<string>('main')
  const ready = ref<boolean>(false)
  const failed = ref<string | null>(null)
  const seat = computed<BrowserSeat | null>(() => drive.value.sessions.find((item) => item.name === chosen.value) ?? drive.value.sessions[0] ?? null)

  async function load(): Promise<void> {
    if (!workspace.ready) {
      return
    }

    try {
      const state = await driveApi.state()

      drive.value = state
      failed.value = null
    } catch (error) {
      failed.value = error instanceof Error ? error.message : 'The browser could not be reached'
    } finally {
      ready.value = true
    }
  }

  async function loadSteps(): Promise<void> {
    const rows = !workspace.ready ? [] : await driveApi.steps().catch(() => [])

    steps.value = rows
  }

  /**
   * Open the browser, capturing into this workspace first when needed.
   */
  async function launch(): Promise<void> {
    if (!proxy.capturingHere) {
      await proxy.togglePause()
    }

    await browserApi.launch()
    await load()
  }

  async function quit(): Promise<void> {
    await browserApi.stop()
    chosen.value = 'main'
    await load()
  }

  async function openSession(input: { name?: string; profile_id?: number }): Promise<void> {
    const opened = await driveApi.openSession(input)

    await load()
    chosen.value = opened.name
  }

  async function closeSession(name: string): Promise<void> {
    await driveApi.closeSession(name)

    if (chosen.value === name) {
      chosen.value = 'main'
    }

    await load()
  }

  /**
   * Keep a session's sign-in as a test account. A session that already
   * belongs to one renews it, unless a name asks for a new one.
   */
  async function saveAccount(from: BrowserSeat, name = ''): Promise<SessionProfile> {
    const fallback = from.name === 'main' ? 'Browser sign-in' : from.name
    const saved = await driveApi.saveAccount(from.name, name || from.profile_id === null ? { name: name || fallback } : {})

    await load()

    return saved
  }

  async function control(holder: 'user' | null): Promise<void> {
    if (seat.value) {
      await driveApi.control(seat.value.name, holder)
      await load()
    }
  }

  async function open(url: string): Promise<BrowserStep | null> {
    if (!seat.value) {
      return null
    }

    const { step } = await driveApi.open(seat.value.name, url)

    await load()

    return step
  }

  realtime.on('browser.updated', () => {
    void load()
  })

  realtime.on('browser.step', (message) => {
    const step = message.data as BrowserStep

    steps.value = [step, ...steps.value.filter((item) => item.id !== step.id)].slice(0, KEPT)
  })

  watch(() => workspace.ready, () => {
    drive.value = { running: false, windowed: true, sessions: [] }
    steps.value = []
    chosen.value = 'main'
    ready.value = false
    void load()
    void loadSteps()
  }, { immediate: true })

  return { drive, steps, chosen, seat, ready, failed, load, loadSteps, launch, quit, openSession, closeSession, saveAccount, control, open }
})
