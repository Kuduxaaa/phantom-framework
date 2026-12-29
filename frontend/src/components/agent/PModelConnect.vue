<script setup lang="ts">
/**
 * Connect a model in place: the providers as a short list, then only
 * what the chosen one needs (`PModelConnectForm`). The parent owns the
 * buttons, so it fits the onboarding and the empty agent page alike.
 */

import { computed, onMounted } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { ModelConnect } from '@/composables/useModelConnect'
import { t } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import { useProvidersStore } from '@/stores/providers'
import PModelConnectForm from './PModelConnectForm.vue'

interface Props {
  connect: ModelConnect
}

defineProps<Props>()

const providers = useProvidersStore()
const connections = useConnectionsStore()

const ORDER = ['anthropic', 'openai', 'gemini', 'deepseek', 'ollama', 'lmstudio', 'openai_compatible']

const presets = computed(() => [...(providers.catalog?.presets ?? [])].sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind)))
const failed = computed<string | null>(() => providers.error ?? connections.error)

onMounted(() => {
  void providers.load()

  if (!connections.model && !connections.loading) {
    void connections.load()
  }
})
</script>

<template>
  <PModelConnectForm v-if="connect.picked.value" :connect="connect" />

  <p v-else-if="failed" class="p-model-connect__error" role="alert">{{ failed }}</p>

  <ul v-else class="p-model-connect" :aria-label="t('agent.connect.providers')">
    <li v-for="preset in presets" :key="preset.kind">
      <button type="button" :disabled="!connections.model" @click="connect.pick(preset)">
        <span>{{ preset.kind === 'openai_compatible' ? t('agent.connect.other') : preset.label }}</span>
        <small>{{ t(preset.mode === 'local' ? 'agent.connect.local' : preset.kind === 'openai_compatible' ? 'agent.connect.otherHint' : 'agent.connect.key') }}</small>
        <PIcon name="chevron-right" :size="14" />
      </button>
    </li>
  </ul>
</template>

<style scoped>
.p-model-connect {
  margin: 0 -12px;
  padding: 0;
  list-style: none;
}

.p-model-connect button {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  height: 44px;
  padding: 0 12px;
  border-radius: var(--r-3);
  text-align: left;
  color: var(--fg-faint);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-model-connect button:hover {
  background: var(--hover);
}

.p-model-connect button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-model-connect span {
  flex: 1;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-model-connect small {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-model-connect__error {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}
</style>
