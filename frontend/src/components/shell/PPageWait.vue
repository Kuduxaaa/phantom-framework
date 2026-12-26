<script setup lang="ts">
/**
 * What stands in for a page until the workspace has loaded: the page's
 * own sheet with a quiet outline of a heading and rows. The outline comes
 * in after a moment, so a fast start does not flash it.
 */

import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { t } from '@/i18n'
</script>

<template>
  <PMainPanel aria-busy="true">
    <div class="p-wait" role="status">
      <span class="sr-only">{{ t('common.states.loading') }}</span>
      <span class="phantom-skeleton p-wait__title" aria-hidden="true" />
      <span v-for="row in 6" :key="row" class="phantom-skeleton p-wait__row" aria-hidden="true" />
    </div>
  </PMainPanel>
</template>

<style scoped>
.p-wait {
  display: grid;
  gap: 10px;
  width: 100%;
  max-width: calc(var(--page-list) + 96px);
  margin-inline: auto;
  padding: var(--page-top) 48px;
  animation: p-wait-in var(--dur-slow) var(--ease-out) 250ms both;
}

.p-wait__title {
  width: 180px;
  height: 28px;
  margin-bottom: 22px;
  border-radius: var(--r-2);
}

.p-wait__row {
  height: 40px;
  border-radius: var(--r-3);
}

@keyframes p-wait-in {
  from {
    opacity: 0;
  }

  to {
    opacity: 1;
  }
}

@media (max-width: 639.98px) {
  .p-wait {
    padding: 16px 12px;
  }
}
</style>
