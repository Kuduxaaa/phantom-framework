/**
 * The research browser of the active vault: its sessions, the one on
 * screen, and the steps taken. The backend owns them; `browser.updated`
 * reloads the sessions and `browser.step` adds a step.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import type { BrowserDrive, BrowserSeat, BrowserStep } from '@/api/driveTypes'
import { realtime } from '@/api/realtime'
import { browserApi, driveApi } from '@/api/resources'
import { useProxyStore } from '@/stores/proxy'
import { useVaultsStore } from '@/stores/vaults'

const KEPT = 200

export const useBrowserDriveStore = defineStore('browserDrive', () => {
  const vaults = useVaultsStore()
  const proxy = useProxyStore()

  const drive = ref<BrowserDrive>({ running: false, windowed: true, sessions: [] })
  const steps = ref<BrowserStep[]>([])
  const chosen = ref<string>('main')
  const ready = ref<boolean>(false)
  const failed = ref<string | null>(null)

  const vaultId = computed<number | null>(() => vaults.activeId)
  const seat = computed<BrowserSeat | null>(() => drive.value.sessions.find((item) => item.name === chosen.value) ?? drive.value.sessions[0] ?? null)

  function here(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    const id = vaultId.value

    if (id === null) {
      return
    }

    try {
      const state = await driveApi.state(id)

      if (id === vaultId.value) {
        drive.value = state
        failed.value = null
      }
    } catch (error) {
      failed.value = error instanceof Error ? error.message : 'The browser could not be reached'
    } finally {
      ready.value = id === vaultId.value
    }
  }

  async function loadSteps(): Promise<void> {
    const id = vaultId.value
    const rows = id === null ? [] : await driveApi.steps(id).catch(() => [])

    if (id === vaultId.value) {
      steps.value = rows
    }
  }

  /**
   * Open the browser, capturing into this vault first when needed.
   */
  async function launch(): Promise<void> {
    if (!proxy.capturingHere) {
      await proxy.togglePause()
    }

    await browserApi.launch(here())
    await load()
  }

  async function quit(): Promise<void> {
    await browserApi.stop(here())
    chosen.value = 'main'
    await load()
  }

  async function openSession(input: { name?: string; profile_id?: number }): Promise<void> {
    const opened = await driveApi.openSession(here(), input)

    await load()
    chosen.value = opened.name
  }

  async function closeSession(name: string): Promise<void> {
    await driveApi.closeSession(here(), name)

    if (chosen.value === name) {
      chosen.value = 'main'
    }

    await load()
  }

  async function control(holder: 'user' | null): Promise<void> {
    if (seat.value) {
      await driveApi.control(here(), seat.value.name, holder)
      await load()
    }
  }

  async function open(url: string): Promise<BrowserStep | null> {
    if (!seat.value) {
      return null
    }

    const { step } = await driveApi.open(here(), seat.value.name, url)

    await load()

    return step
  }

  realtime.on('browser.updated', (message) => {
    if ((message.data as { vault_id: number }).vault_id === vaultId.value) {
      void load()
    }
  })

  realtime.on('browser.step', (message) => {
    const step = message.data as BrowserStep

    if (message.vault_id === undefined || message.vault_id === null || message.vault_id === vaultId.value) {
      steps.value = [step, ...steps.value.filter((item) => item.id !== step.id)].slice(0, KEPT)
    }
  })

  watch(vaultId, () => {
    drive.value = { running: false, windowed: true, sessions: [] }
    steps.value = []
    chosen.value = 'main'
    ready.value = false
    void load()
    void loadSteps()
  }, { immediate: true })

  return { drive, steps, chosen, seat, ready, failed, load, loadSteps, launch, quit, openSession, closeSession, control, open }
})
