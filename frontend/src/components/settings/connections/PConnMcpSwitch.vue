<script setup lang="ts">
/**
 * The MCP server switch: every agent connection (MCP endpoints and the
 * Agent Bridge) on or off at once. Off, agents get `503 mcp_disabled`
 * and their open streams close; the interface keeps working. Only the
 * user can change it.
 */

import { computed, onMounted } from 'vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { t } from '@/i18n'
import { useMcpSwitchStore } from '@/stores/mcpSwitch'
import './connections.css'

const mcp = useMcpSwitchStore()

const enabled = computed<boolean>(() => mcp.state?.enabled ?? true)

onMounted(() => {
  if (!mcp.state) {
    void mcp.load()
  }
})
</script>

<template>
  <div class="p-conn-card p-mcp-switch" :class="{ 'is-off': mcp.state && !enabled }">
    <div class="p-mcp-switch__text">
      <strong>{{ enabled ? t('connections.mcp.titleOn') : t('connections.mcp.titleOff') }}</strong>
      <span v-if="enabled">{{ t('connections.mcp.textOn') }}</span>
      <i18n-t v-else keypath="connections.mcp.textOff" tag="span">
        <template #code><code class="p-conn-mono">503 mcp_disabled</code></template>
      </i18n-t>
    </div>
    <PToggle
      :model-value="enabled"
      :disabled="!mcp.state || mcp.saving"
      :aria-label="t('connections.mcp.label')"
      @update:model-value="mcp.save"
    />
  </div>
  <p v-if="mcp.loadError" class="p-conn-error" role="alert">{{ t('connections.mcp.loadFailed', { error: mcp.loadError }) }}</p>
</template>

<style scoped>
.p-mcp-switch {
  flex-direction: row;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.p-mcp-switch.is-off {
  background: var(--sev-medium-bg);
  box-shadow: inset 0 0 0 1px var(--sev-medium-bd);
}

.p-mcp-switch__text {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.p-mcp-switch__text strong {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-mcp-switch__text span {
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-muted);
}
</style>
