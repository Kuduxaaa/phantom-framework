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
  gap: 8px;
  padding-block: 16px;
  border-block: 1px solid var(--line-soft);
}

.p-timeline-stats__stat {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-timeline-stats__stat span {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-timeline-stats__stat b {
  font-size: var(--t-xl);
  font-weight: 500;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}

.p-timeline-stats__stat .is-err {
  color: var(--err);
}

@media (max-width: 639.98px) {
  .p-timeline-stats {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
</style>
