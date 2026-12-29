<script setup lang="ts">
/**
 * The Privacy section of Settings: what AI agents, downloads and exports
 * receive of captured secrets, whether agents ask before active testing,
 * and what agents may do with Intruder.
 */

import { onMounted } from 'vue'
import { t } from '@/i18n'
import { useRedactionStore } from '@/stores/redaction'
import PSettingsAgents from './PSettingsAgents.vue'
import PSettingsApprovals from './PSettingsApprovals.vue'
import PSettingsExports from './PSettingsExports.vue'
import PSettingsIntruder from './PSettingsIntruder.vue'

const redaction = useRedactionStore()

onMounted(() => {
  void redaction.load()
})
</script>

<template>
  <template v-if="redaction.policy">
    <PSettingsAgents />
    <PSettingsExports />
    <PSettingsApprovals />
    <PSettingsIntruder />
  </template>

  <div v-else-if="redaction.loadError" class="p-settings-privacy__error">
    {{ t('settings.privacy.loadError', { error: redaction.loadError }) }}
    <button type="button" @click="redaction.load()">{{ t('settings.privacy.retry') }}</button>
  </div>

  <div v-else class="p-settings-privacy__loading" role="status" aria-busy="true" :aria-label="t('settings.privacy.loading')">
    <span class="phantom-skeleton" aria-hidden="true" />
    <span class="phantom-skeleton" aria-hidden="true" />
  </div>
</template>

<style scoped>
.p-settings-privacy__error {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: var(--t-base);
  color: var(--err);
}

.p-settings-privacy__error button {
  font-weight: 500;
  color: var(--fg);
}

.p-settings-privacy__loading {
  display: grid;
  gap: 16px;
}

.p-settings-privacy__loading span {
  height: 220px;
  border-radius: var(--r-4);
}
</style>
