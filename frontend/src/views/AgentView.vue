<script setup lang="ts">
/**
 * Agent: longer conversations with the agents working in this workspace.
 * The sidebar holds the conversations (and, folded, the agents); the
 * main sheet the open conversation (the same one the agent panel shows
 * elsewhere) under a quiet header: title, what the agent sees, open
 * work, the agent's status, the Sharing and Navigate chips and ⋯. The
 * thread and composer share one centred reading measure.
 * `?conversation=` opens one.
 */

import { onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PAgentPageHead from '@/components/agent/PAgentPageHead.vue'
import PAgentWorkspace from '@/components/agent/PAgentWorkspace.vue'
import { useAgentConversationsStore } from '@/stores/agentConversations'

const route = useRoute()
const conversations = useAgentConversationsStore()

function openFromRoute(): void {
  const id = Number(route.query.conversation)

  if (Number.isInteger(id) && id > 0) {
    conversations.select(id)
  }
}

onMounted(openFromRoute)
watch(() => route.query.conversation, openFromRoute)
</script>

<template>
  <PMainPanel>
    <div class="p-agent-page">
      <PAgentPageHead />
      <PAgentWorkspace />
    </div>
  </PMainPanel>
</template>

<style scoped>
.p-agent-page {
  flex: 1;
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
</style>
