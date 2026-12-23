/**
 * Intruder attacks of the active vault: the list shown in the proxy
 * sidebar, the open attack, and the lifecycle actions. `fromFlow` and
 * `fromTemplate` start a draft from any tool and bump `focusTick`, which
 * the proxy page watches to switch to Intruder.
 *
 * The backend owns every attack and its results. `attack.updated` keeps
 * summaries and the open attack current (progress events at most every
 * half second); `attack.results` bumps a per-attack counter that result
 * views watch to fetch new rows. Events never carry payloads.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { intruderApi } from '@/api/resources'
import type { Attack, AttackCreate, AttackSummary, AttackUpdate } from '@/api/intruderTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

type Progress = Pick<AttackSummary, 'id' | 'status' | 'total' | 'sent' | 'errors' | 'matched' | 'rate'>

export const useIntruderStore = defineStore('intruder', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const attacks = ref<AttackSummary[]>([])
  const activeId = ref<number | null>(null)
  const current = ref<Attack | null>(null)
  const loading = ref<boolean>(false)
  const ticks = ref<Record<number, number>>({})
  const focusTick = ref<number>(0)

  const vaultId = computed<number | null>(() => vaults.activeId)
  const running = computed<number>(() => attacks.value.filter((attack) => attack.status === 'running').length)

  function requireVault(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    const id = vaultId.value

    if (id === null) {
      attacks.value = []

      return
    }

    loading.value = true

    try {
      attacks.value = await intruderApi.list(id)
    } catch (error) {
      ui.fail(error)
    } finally {
      loading.value = false
    }
  }

  function upsert(summary: AttackSummary): void {
    const index = attacks.value.findIndex((attack) => attack.id === summary.id)

    attacks.value = index >= 0
      ? attacks.value.map((attack) => (attack.id === summary.id ? { ...attack, ...summary } : attack))
      : [summary, ...attacks.value]

    if (current.value?.id === summary.id) {
      current.value = { ...current.value, ...summary }
    }
  }

  async function open(id: number | null): Promise<void> {
    activeId.value = id

    if (id === null) {
      current.value = null

      return
    }

    try {
      const attack = await intruderApi.get(requireVault(), id)

      if (activeId.value === id) {
        current.value = attack
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  async function create(input: AttackCreate): Promise<Attack | null> {
    try {
      const attack = await intruderApi.create(requireVault(), input)

      upsert(attack)
      activeId.value = attack.id
      current.value = attack

      return attack
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  /**
   * Start a draft from a history flow with its parameters marked, and
   * ask the proxy page to show it.
   */
  async function fromFlow(flowId: number): Promise<void> {
    if (await create({ flow_id: flowId, auto_mark: true })) {
      focusTick.value += 1
      ui.notify('Sent to Intruder')
    }
  }

  /**
   * Start a draft from a raw request (Repeater) and show it.
   */
  async function fromTemplate(input: AttackCreate): Promise<void> {
    if (await create({ ...input, auto_mark: true })) {
      focusTick.value += 1
      ui.notify('Sent to Intruder')
    }
  }

  /**
   * A new draft with everything an earlier attack was set up with, to
   * change or start again; the earlier one keeps its results.
   */
  async function again(attack: Attack): Promise<void> {
    await create({
      name:         attack.name,
      scheme:       attack.scheme as 'http' | 'https',
      host:         attack.host,
      port:         attack.port,
      template:     attack.template,
      strategy:     attack.strategy,
      payload_sets: attack.payload_sets,
      matchers:     attack.matchers,
      options:      attack.options,
    })
  }

  async function update(id: number, input: AttackUpdate): Promise<Attack | null> {
    const attack = await intruderApi.update(requireVault(), id, input)

    upsert(attack)

    if (current.value?.id === id) {
      current.value = attack
    }

    return attack
  }

  async function control(id: number, action: 'start' | 'pause' | 'resume' | 'cancel'): Promise<void> {
    try {
      const attack = await intruderApi[action](requireVault(), id)

      upsert(attack)

      if (attack.active && attack.status !== 'running') {
        void settle(id)
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * After a pause or cancel, re-read the attack until its last in-flight
   * requests are written (`active` false), so Resume enables itself.
   */
  async function settle(id: number, tries = 20): Promise<void> {
    for (let attempt = 0; attempt < tries; attempt += 1) {
      await new Promise((resolve) => window.setTimeout(resolve, 500))

      const attack = await intruderApi.get(requireVault(), id).catch(() => null)

      if (!attack) {
        return
      }

      upsert(attack)

      if (!attack.active || attack.status === 'running') {
        return
      }
    }
  }

  async function remove(id: number): Promise<void> {
    try {
      await intruderApi.remove(requireVault(), id)
      forget(id)
      ui.notify('Attack deleted')
    } catch (error) {
      ui.fail(error)
    }
  }

  function forget(id: number): void {
    attacks.value = attacks.value.filter((attack) => attack.id !== id)

    if (activeId.value === id) {
      activeId.value = attacks.value[0]?.id ?? null
      current.value = null

      if (activeId.value !== null) {
        void open(activeId.value)
      }
    }
  }

  realtime.on('attack.updated', (message) => {
    const data = message.data as { action: string; attack: AttackSummary | Progress }

    if (data.action === 'deleted') {
      forget(data.attack.id)
    } else if (data.action === 'progress') {
      const known = attacks.value.find((attack) => attack.id === data.attack.id)

      if (known) {
        upsert({ ...known, ...data.attack })
      }
    } else {
      const summary = data.attack as AttackSummary

      upsert(summary)

      if (summary.active && summary.status !== 'running') {
        void settle(summary.id)
      }
    }
  })

  realtime.on('attack.results', (message) => {
    const data = message.data as { attack_id: number }

    ticks.value = { ...ticks.value, [data.attack_id]: (ticks.value[data.attack_id] ?? 0) + 1 }
  })

  watch(vaultId, () => {
    activeId.value = null
    current.value = null
    void load()
  }, { immediate: true })

  return {
    attacks, activeId, current, loading, ticks, focusTick, running,
    requireVault, load, open, create, fromFlow, fromTemplate, again, update, control, remove, upsert,
  }
})
