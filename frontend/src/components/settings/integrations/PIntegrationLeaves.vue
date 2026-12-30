<script setup lang="ts">
/**
 * What leaves the workstation through Slack or Linear, and when: said
 * before connecting and kept in sight afterwards.
 */

import type { IntegrationKind } from '@/api/integrationTypes'
import { t } from '@/i18n'
import { INTEGRATION_HOSTS } from '@/utils/integrations'

interface Props {
  kind: IntegrationKind
}

defineProps<Props>()
</script>

<template>
  <section class="p-integration-leaves">
    <h4>{{ t('integrations.leaves.title') }}</h4>
    <ul>
      <li>{{ t('integrations.leaves.nothing') }}</li>
      <li>{{ t('integrations.leaves.asked') }}</li>
      <li>{{ t('integrations.leaves.answer', { host: INTEGRATION_HOSTS[kind] }) }}</li>
      <li v-if="kind === 'linear'">{{ t('integrations.leaves.issues') }}</li>
      <li>{{ t('integrations.leaves.others') }}</li>
    </ul>
  </section>
</template>

<style scoped>
.p-integration-leaves h4 {
  margin: 0 0 6px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-integration-leaves ul {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0 0 0 16px;
  list-style: disc;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}
</style>
