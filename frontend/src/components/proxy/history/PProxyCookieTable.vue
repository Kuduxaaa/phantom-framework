<script setup lang="ts">
/**
 * Table of the cookies an exchange sent and set: name, value, domain and
 * flags, each cut off with the full text on hover.
 */

import type { Cookie } from '@/utils/cookies'

interface Props {
  cookies: Cookie[]
}

defineProps<Props>()
</script>

<template>
  <div class="p-detail__cookies">
    <div class="p-detail__crow is-head">
      <span>Name</span><span>Value</span><span>Domain</span><span>Flags</span>
    </div>
    <div v-for="(cookie, index) in cookies" :key="index" class="p-detail__crow">
      <span class="is-name" :title="cookie.name">{{ cookie.name }}</span>
      <span :title="cookie.value">{{ cookie.value }}</span>
      <span :title="cookie.domain">{{ cookie.domain }}</span>
      <span :title="cookie.flags">{{ cookie.flags }}</span>
    </div>
  </div>
</template>

<style scoped>
.p-detail__cookies {
  flex: 1;
  min-height: 0;
  overflow: auto;
  margin: 0 10px 10px;
  padding: 6px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-detail__crow {
  display: grid;
  grid-template-columns: 1fr 1.4fr 1fr 0.8fr;
  gap: 10px;
  padding: 7px 8px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-detail__crow:not(.is-head):hover {
  background: var(--hover);
}

.p-detail__crow.is-head {
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-detail__crow span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-detail__crow .is-name {
  color: var(--fg);
}
</style>
