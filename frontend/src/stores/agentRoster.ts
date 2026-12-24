/**
 * The agents a conversation can be held with: those registered through
 * Settings → Connections, with their status from real activity
 * (`agent.status` and `agent.updated` on the WebSocket refresh it).
 * Each agent says honestly what its protocol can do: a Bridge client
 * receives messages as they arrive, an MCP-only client checks its inbox.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { connectionsApi } from '@/api/resources'
import { realtime } from '@/api/realtime'
import type { AgentRead, AgentStatus } from '@/api/connectionsTypes'
import { t } from '@/i18n'

const ONLINE = ['connected', 'connecting', 'degraded']

/**
 * Whether an agent is reachable now.
 */
export function isOnline(agent: AgentRead | undefined): boolean {
  return Boolean(agent && ONLINE.includes(agent.status))
}

/**
 * What the agent's protocol lets it do with a conversation, in words.
 */
export function protocolLimits(agent: AgentRead): string {
  if (agent.connection_type === 'provider') {
    return t('agent.protocol.provider', { mode: modeLabel(agent.provider?.mode ?? 'remote') })
  }

  if (agent.connection_type !== 'bridge') {
    return t('agent.protocol.mcp')
  }

  const declared = agent.declared_capabilities.bridge
  const streams = Array.isArray(declared) && declared.includes('streaming')

  return streams ? t('agent.protocol.bridgeStreams') : t('agent.protocol.bridge')
}

/**
 * Where a provider runs, in words ("local", "remote").
 */
export function modeLabel(mode: string): string {
  return mode === 'local' || mode === 'remote' ? t(`agent.modes.${mode}`) : mode
}

/**
 * An agent's connection status in words ("connected", "degraded").
 */
export function statusLabel(status: string): string {
  return isAgentStatus(status) ? t(`agent.status.${status}`) : status
}

function isAgentStatus(status: string): status is AgentStatus {
  return ['disconnected', 'connecting', 'connected', 'degraded', 'expired', 'revoked'].includes(status)
}

export const useAgentRosterStore = defineStore('agentRoster', () => {
  const agents = ref<AgentRead[]>([])
  const loaded = ref<boolean>(false)
  const error = ref<string | null>(null)

  const forWorkspace = computed<AgentRead[]>(() => agents.value.filter((agent) => agent.status !== 'revoked'))

  /**
   * Who a new conversation starts with: a connected model, which always
   * answers, else an agent that is here now, else the first one.
   */
  const preferred = computed<AgentRead | undefined>(() => forWorkspace.value.find((agent) => agent.connection_type === 'provider') ?? forWorkspace.value.find(isOnline) ?? forWorkspace.value[0])

  const anyOnline = computed<boolean>(() => forWorkspace.value.some(isOnline))

  /**
   * Read the agents.
   */
  async function load(): Promise<void> {
    try {
      agents.value = await connectionsApi.agents()
      error.value = null
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : t('agent.toasts.couldNotLoad')
    } finally {
      loaded.value = true
    }
  }

  /**
   * One agent by its public id.
   */
  function byId(id: string | null | undefined): AgentRead | undefined {
    return id ? agents.value.find((agent) => agent.id === id) : undefined
  }

  /**
   * Apply a status change at once, then re-read the details.
   */
  function onStatus(agentId: unknown, status: unknown): void {
    const agent = typeof agentId === 'string' ? byId(agentId) : undefined

    if (agent && typeof status === 'string') {
      agent.status = status as AgentRead['status']
    }

    if (loaded.value) {
      void load()
    }
  }

  realtime.on('agent.status', (message) => onStatus(message.data?.agent_id, message.data?.status))

  for (const event of ['agent.updated', 'agent.token.updated', 'agent.token.revoked']) {
    realtime.on(event, () => loaded.value && void load())
  }

  return { agents, loaded, error, forWorkspace, preferred, anyOnline, load, byId }
})
