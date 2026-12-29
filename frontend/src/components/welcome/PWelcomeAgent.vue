<script setup lang="ts">
/**
 * The last step: who works here. A model Phantom calls itself comes
 * first (`PModelConnect`); someone who already works in Claude Code,
 * Codex or another MCP client can connect that instead, with the pieces
 * of Settings → AI & Agents: the client, the token form and the token
 * shown once with that client's steps, and the MCP server switch while
 * that server is off.
 */

import { computed, onMounted } from 'vue'
import { bridgeClients } from '@/composables/useBridgeFlow'
import type { WelcomeFlow } from '@/composables/useWelcomeFlow'
import { t } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import { useMcpSwitchStore } from '@/stores/mcpSwitch'
import { useProvidersStore } from '@/stores/providers'
import PModelConnect from '@/components/agent/PModelConnect.vue'
import PAiBridgeClients from '@/components/settings/ai/PAiBridgeClients.vue'
import PAiBridgeForm from '@/components/settings/ai/PAiBridgeForm.vue'
import PConnMcpSwitch from '@/components/settings/connections/PConnMcpSwitch.vue'
import PConnTokenResult from '@/components/settings/connections/PConnTokenResult.vue'
import '@/components/organisms/composer-content.css'
import '@/components/settings/connections/connections.css'

interface Props {
  flow: WelcomeFlow
}

const props = defineProps<Props>()

const connections = useConnectionsStore()
const providers = useProvidersStore()
const mcp = useMcpSwitchStore()

const bridge = computed(() => props.flow.bridge)
const placeholder = computed<string | undefined>(() => bridgeClients().find((item) => item.key === bridge.value.client.value)?.placeholder)

onMounted(() => {
  void mcp.load()

  if (!connections.model && !connections.loading) {
    void connections.load()
  }
})
</script>

<template>
  <div class="p-welcome-agent">
    <PConnMcpSwitch v-if="flow.external.value && mcp.state?.enabled === false" />

    <template v-if="!flow.external.value">
      <p v-if="flow.agentStage.value === 'connected'" class="p-welcome-agent__issued" role="status">{{ t('welcome.agent.connected', { name: providers.items[0]?.display_name ?? '' }) }}</p>
      <PModelConnect v-else :connect="flow.model" />

      <p v-if="flow.agentStage.value === 'pick'" class="p-welcome-agent__other">
        {{ t('welcome.agent.other') }}
        <button type="button" @click="flow.external.value = true">{{ t('welcome.agent.otherAction') }}</button>
      </p>
    </template>

    <template v-else-if="flow.agent.value">
      <p class="p-welcome-agent__issued" role="status">{{ t('welcome.agent.issued') }}</p>
      <PConnTokenResult :issued="flow.agent.value.issued" :rotated="false" :client="flow.agent.value.client" />
    </template>

    <p v-else-if="connections.error && !connections.model" class="p-conn-error" role="alert">
      {{ t('welcome.agent.loadFailed', { error: connections.error }) }}
    </p>

    <PAiBridgeClients v-else-if="!bridge.client.value" @pick="bridge.choose" />

    <template v-else-if="connections.model">
      <PAiBridgeForm :form="bridge.form" :model="connections.model" :placeholder="placeholder" />
      <p v-if="bridge.error.value" class="p-conn-error" role="alert">{{ bridge.error.value }}</p>
    </template>

    <p v-if="flow.error.value" class="p-conn-error" role="alert">{{ flow.error.value }}</p>
  </div>
</template>

<style scoped>
.p-welcome-agent {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.p-welcome-agent__other {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-welcome-agent__other button {
  font-weight: 500;
  color: var(--fg);
  text-decoration: underline;
  text-decoration-color: var(--line-strong);
  text-underline-offset: 3px;
}

.p-welcome-agent__issued {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
}
</style>
