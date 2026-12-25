/**
 * The agents the user set up, which a conversation can call with `@`.
 */

import { defineStore } from 'pinia'
import { ref } from 'vue'
import { teamApi } from '@/api/resources'
import type { TeamAgent, TeamAgentInput } from '@/api/teamTypes'

export const useTeamStore = defineStore('team', () => {
  const agents = ref<TeamAgent[]>([])

  async function loadAgents(): Promise<void> {
    agents.value = await teamApi.agents()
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

  return { agents, loadAgents, save, dismiss, restore }
})
