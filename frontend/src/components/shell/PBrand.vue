<script setup lang="ts">
/**
 * Phantom's name at the top of the sidebar; it opens the overview.
 */

import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { t } from '@/i18n'
import { OVERVIEW_PATH } from '@/utils/navItems'
</script>

<template>
  <RouterLink :to="OVERVIEW_PATH" class="p-brand" :title="t('shell.channels.overview')">
    <PToriiMark :size="16" />
    <span>Phantom</span>
  </RouterLink>
</template>

<style scoped>
.p-brand {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 10px;
  height: 30px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-md);
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--fg);
}

.p-brand:hover {
  background: var(--hover);
}

.p-brand:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-brand span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
