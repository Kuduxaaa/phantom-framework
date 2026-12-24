/**
 * The agents the user set up, and what they work on in the active vault.
 * `team.updated` keeps the list and the open run current; a burst of
 * events reads the run once.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { bridgeApi, teamApi } from '@/api/resources'
import type { TeamAgent, TeamAgentInput, TeamRun, TeamRunInput, TeamRunSummary } from '@/api/teamTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

const SETTLE_MS = 250

export const useTeamStore = defineStore('team', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const agents = ref<TeamAgent[]>([])
  const runs = ref<TeamRunSummary[]>([])
  const current = ref<TeamRun | null>(null)
  const openId = ref<number | null>(null)
  const ready = ref<boolean>(false)

  const vaultId = computed<number | null>(() => vaults.activeId)

  let timer: number | null = null

  function requireVault(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function loadAgents(): Promise<void> {
    agents.value = await teamApi.agents()
  }

  async function load(): Promise<void> {
    const id = vaultId.value

    if (id === null) {
      return
    }

    try {
      const [found] = await Promise.all([teamApi.runs(id), loadAgents()])

      if (id === vaultId.value) {
        runs.value = found
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      ready.value = id === vaultId.value
    }
  }

  function keep(run: TeamRun): void {
    runs.value = runs.value.some((item) => item.id === run.id) ? runs.value.map((item) => (item.id === run.id ? run : item)) : [run, ...runs.value]

    if (openId.value === run.id) {
      current.value = run
    }
  }

  async function open(id: number | null): Promise<void> {
    openId.value = id

    if (current.value?.id !== id) {
      current.value = null
    }

    if (id !== null) {
      keep(await teamApi.run(requireVault(), id))
    }
  }

  async function start(input: TeamRunInput): Promise<TeamRun> {
    const run = await teamApi.start(requireVault(), input)

    keep(run)

    return run
  }

  const stop = async (id: number): Promise<void> => keep(await teamApi.stop(requireVault(), id))
  const say = async (id: number, text: string, to: string): Promise<void> => keep(await teamApi.say(requireVault(), id, text, to))

  async function decide(approvalId: number, decision: 'approve' | 'deny'): Promise<void> {
    await bridgeApi.decide(approvalId, decision)

    if (current.value) {
      keep(await teamApi.run(requireVault(), current.value.id))
    }
  }

  async function record(runId: number, claimId: number): Promise<number> {
    const { finding_id: id } = await teamApi.record(requireVault(), runId, claimId)

    keep(await teamApi.run(requireVault(), runId))

    return id
  }

  function forget(id: number): void {
    runs.value = runs.value.filter((item) => item.id !== id)
  }

  async function remove(id: number): Promise<void> {
    await teamApi.remove(requireVault(), id)
    forget(id)
  }

  /**
   * Save an agent: a new one without an id.
   */
  async function save(input: TeamAgentInput, id: number | null): Promise<void> {
    if (id === null) {
      await teamApi.addAgent(input)
    } else {
      await teamApi.saveAgent(id, input)
    }

    await loadAgents()
  }

  async function dismiss(id: number): Promise<void> {
    await teamApi.removeAgent(id)
    await loadAgents()
  }

  async function restore(): Promise<void> {
    agents.value = await teamApi.restore()
  }

  function refresh(): void {
    if (timer !== null) {
      return
    }

    timer = window.setTimeout(() => {
      timer = null

      const id = openId.value

      if (id !== null && vaultId.value !== null) {
        teamApi.run(vaultId.value, id).then(keep).catch(() => undefined)
      }
    }, SETTLE_MS)
  }

  realtime.on('team.updated', (message) => {
    const data = message.data as { action: string; id: number; status: TeamRun['status']; phase: TeamRun['phase'] }

    if (data.action === 'deleted') {
      forget(data.id)

      return
    }

    runs.value = runs.value.map((item) => (item.id === data.id ? { ...item, status: data.status, phase: data.phase } : item))

    if (openId.value === data.id) {
      refresh()
    }
  })

  realtime.on('bridge.message', () => current.value?.status === 'running' && refresh())
  realtime.on('bridge.approval', () => current.value?.status === 'running' && refresh())
  realtime.on('reconnected', () => {
    if (ready.value) {
      void load()
      refresh()
    }
  })

  watch(vaultId, () => {
    runs.value = []
    current.value = null
    ready.value = false
    void load()
  }, { immediate: true })

  return { agents, runs, current, openId, ready, loadAgents, load, open, start, stop, say, decide, record, remove, save, dismiss, restore }
})
