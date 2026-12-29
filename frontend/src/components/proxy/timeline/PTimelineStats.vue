<script setup lang="ts">
/**
 * Row of summary figures for the focused timeline range. A non-zero
 * figure marked with the error tone is shown in the error colour.
 */

import type { TimelineStat } from '@/utils/timeline'

interface Props {
  stats: TimelineStat[]
}

defineProps<Props>()
</script>

<template>
  <section class="p-timeline-stats">
    <div v-for="stat in stats" :key="stat.label" class="p-timeline-stats__stat">
      <span>{{ stat.label }}</span>
      <b :class="{ 'is-err': stat.tone === 'err' && stat.value !== '0' }">{{ stat.value }}</b>
    </div>
  </section>
</template>

<style scoped>
.p-timeline-stats {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
}

.p-timeline-stats__stat {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 14px 16px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-timeline-stats__stat span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-timeline-stats__stat b {
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.is-err {
  color: var(--err);
}

@media (max-width: 639.98px) {
  .p-timeline-stats {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
</style>
