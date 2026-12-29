<script setup lang="ts">
/**
 * "HTTP/2" card (`docs/guides/proxy/protocols.md`): whether tunnels whose
 * server speaks HTTP/2 are offered HTTP/2 towards the browser too. On by
 * default; a change applies to the next connection the browser opens.
 */

import { onMounted, ref } from 'vue'
import { proxyApi } from '@/api/resources'
import PToggle from '@/components/atoms/PToggle.vue'
import PSettingsCard from './PSettingsCard.vue'
import { useUiStore } from '@/stores/ui'

const TEXT = 'When a server speaks HTTP/2, the browser talks HTTP/2 to Phantom too, and each stream is recorded as its own request. Turn it off to keep every tunnel on HTTP/1.1.'

const ui = useUiStore()

const http2 = ref<boolean | null>(null)
const saving = ref<boolean>(false)

async function change(value: boolean): Promise<void> {
  saving.value = true

  try {
    http2.value = (await proxyApi.saveProtocols({ http2: value })).http2
    ui.notify(http2.value ? 'HTTP/2 on for new connections' : 'New connections stay on HTTP/1.1')
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

onMounted(async () => {
  try {
    http2.value = (await proxyApi.protocols()).http2
  } catch (error) {
    ui.fail(error)
  }
})
</script>

<template>
  <PSettingsCard icon="layers" title="HTTP/2" :text="TEXT">
    <label v-if="http2 !== null" class="p-protocols">
      <span class="p-protocols__text">
        <strong>{{ http2 ? 'HTTP/2 when the server speaks it' : 'HTTP/1.1 only' }}</strong>
        <small>Connections already open keep the version they started with.</small>
      </span>
      <PToggle :model-value="http2" :disabled="saving" aria-label="Offer HTTP/2 inside tunnels" @update:model-value="change" />
    </label>
  </PSettingsCard>
</template>

<style scoped>
.p-protocols {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  cursor: pointer;
}

.p-protocols__text {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.p-protocols__text strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-protocols__text small {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}
</style>
