<script setup lang="ts">
/**
 * The busiest hosts in the focused timeline range, each with
 * a meter relative to the busiest one, its error count and average
 * latency.
 */

import type { TimelineHost } from '@/utils/timeline'

interface Props {
  hosts: TimelineHost[]
}

defineProps<Props>()
</script>

<template>
  <section class="p-timeline-hosts">
    <div class="p-timeline-hosts__title">Hosts in range</div>

    <div class="p-timeline-hosts__list">
      <div v-for="row in hosts" :key="row.host" class="p-timeline-hosts__row">
        <span class="p-timeline-hosts__name">{{ row.host }}</span>
        <span class="p-timeline-hosts__meter"><i :style="{ width: `${Math.max(2, row.share * 100)}%` }" /></span>
        <span class="p-timeline-hosts__num">{{ row.count }}</span>
        <span class="p-timeline-hosts__num" :class="{ 'is-err': row.errors }">{{ row.errors }} err</span>
        <span class="p-timeline-hosts__num">{{ row.latency ? `${row.latency} ms` : '—' }}</span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.p-timeline-hosts__title {
  font-size: var(--t-md);
  font-weight: 500;
}

.p-timeline-hosts__list {
  display: grid;
  gap: 2px;
  margin: 6px -8px 0;
}

.p-timeline-hosts__row {
  display: grid;
  grid-template-columns: minmax(140px, 1.2fr) 2fr 60px 64px 72px;
  align-items: center;
  gap: 14px;
  height: 32px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
}

.p-timeline-hosts__row:hover {
  background: var(--hover);
}

.p-timeline-hosts__name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-timeline-hosts__meter {
  height: 4px;
  border-radius: var(--r-1);
  background: var(--fill-1);
  overflow: hidden;
}

.p-timeline-hosts__meter i {
  display: block;
  height: 100%;
  border-radius: var(--r-1);
  background: var(--fg-subtle);
}

.p-timeline-hosts__num {
  text-align: right;
  color: var(--fg-subtle);
  font-variant-numeric: tabular-nums;
}

.p-timeline-hosts__num.is-err {
  color: var(--err);
}

@media (max-width: 639.98px) {
  .p-timeline-hosts__row {
    grid-template-columns: minmax(0, 1fr) auto auto auto;
  }

  .p-timeline-hosts__meter {
    display: none;
  }
}
</style>
