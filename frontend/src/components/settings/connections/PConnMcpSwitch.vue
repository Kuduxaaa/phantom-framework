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
  <div class="p-group p-mcp-switch" :class="{ 'is-off': mcp.state && !enabled }">
    <div class="p-group__row">
      <div class="p-group__text">
        <strong>{{ enabled ? t('connections.mcp.titleOn') : t('connections.mcp.titleOff') }}</strong>
        <small v-if="enabled">{{ t('connections.mcp.textOn') }}</small>
        <i18n-t v-else keypath="connections.mcp.textOff" tag="small">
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
  </div>
  <p v-if="mcp.loadError" class="p-conn-error" role="alert">{{ t('connections.mcp.loadFailed', { error: mcp.loadError }) }}</p>
</template>
