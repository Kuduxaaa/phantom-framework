<script setup lang="ts">
/**
 * Settings › Integrations › Slack and Linear: both services, each off
 * until the user connects it here. Everything is set on this page;
 * nothing needs a file, a variable or a restart.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { providersApi } from '@/api/resources'
import type { Provider } from '@/api/providerTypes'
import { t } from '@/i18n'
import { useIntegrationsStore } from '@/stores/integrations'
import PIntegrationEntry from './PIntegrationEntry.vue'

const store = useIntegrationsStore()

const providers = ref<Provider[]>([])

/**
 * The models to choose from; without them the services still connect.
 */
async function loadProviders(): Promise<void> {
  try {
    providers.value = await providersApi.list()
  } catch {
    providers.value = []
  }
}

onMounted(() => {
  void store.load()
  void loadProviders()
})
</script>

<template>
  <PSettingsCard icon="send" :title="t('integrations.title')" :text="t('integrations.text')">
    <div v-if="store.loadError && store.items === null" class="p-integrations__failure" role="alert">
      <p>{{ t('integrations.loadFailed', { error: store.loadError }) }}</p>
      <PButton variant="secondary" @click="store.load()">{{ t('integrations.retry') }}</PButton>
    </div>

    <template v-else-if="store.items === null">
      <span class="phantom-skeleton p-integrations__loading" aria-hidden="true" />
      <span class="phantom-skeleton p-integrations__loading" aria-hidden="true" />
    </template>

    <div v-else class="p-integrations">
      <PIntegrationEntry v-for="item in store.items" :key="item.kind" :item="item" :providers="providers" />
    </div>
  </PSettingsCard>
</template>

<style scoped>
.p-integrations {
  display: flex;
  flex-direction: column;
  gap: 10px;
  container-type: inline-size;
}

.p-integrations__loading {
  display: block;
  height: 64px;
  border-radius: var(--r-3);
}

.p-integrations__failure {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-integrations__failure p {
  flex: 1;
  min-width: 0;
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--err);
  overflow-wrap: anywhere;
}
</style>
