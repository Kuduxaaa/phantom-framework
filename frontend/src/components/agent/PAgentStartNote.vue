<script setup lang="ts">
/**
 * What to know before the first message, in one quiet line: where the
 * model runs and whether actions wait for approval, or
 * whether an external agent can be reached now (messages wait for it
 * otherwise) and its protocol limits.
 */

import type { AgentRead } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { isOnline, protocolLimits } from '@/stores/agentRoster'

interface Props {
  agent: AgentRead | undefined
}

defineProps<Props>()

const conversations = useAgentConversationsStore()
</script>

<template>
  <span v-if="agent?.provider">
    {{ t(agent.provider.mode === 'local' ? 'agent.start.providerLocal' : 'agent.start.providerRemote') }}
    {{ t(conversations.draftBypass ? 'agent.start.providerBypass' : 'agent.start.providerNote') }}
  </span>
  <span v-else-if="agent">
    {{ isOnline(agent) ? t('agent.start.connected') : t('agent.start.queued') }}
    {{ t('agent.start.limits', { limits: protocolLimits(agent) }) }}
  </span>
</template>
