<script setup lang="ts">
/**
 * Tooltip over the hovered timeline bucket: its time slice, request and
 * error counts, and average latency. `left` is the anchor in pixels from
 * the left edge of the plot.
 */

import { clockLabel, type TimelineBucket } from '@/utils/timeline'

interface Props {
  bucket: TimelineBucket
  left:   number
}

defineProps<Props>()
</script>

<template>
  <div class="p-timeline-tip" :style="{ left: `${left}px` }">
    <div class="p-timeline-tip__time">{{ clockLabel(bucket.start, true) }} – {{ clockLabel(bucket.end, true) }}</div>
    <div v-if="bucket.ok + bucket.errors === 0">No requests</div>
    <div v-else><b>{{ bucket.ok + bucket.errors }}</b> requests</div>
    <div v-if="bucket.errors" class="is-err"><b>{{ bucket.errors }}</b> errors</div>
    <div v-if="bucket.latency">avg <b>{{ bucket.latency }} ms</b></div>
  </div>
</template>

<style scoped>
.p-timeline-tip {
  position: absolute;
  top: 0;
  translate: -50% 0;
  display: grid;
  gap: 2px;
  min-width: 150px;
  padding: 8px 10px;
  border-radius: var(--r-2);
  background: var(--floating);
  box-shadow: var(--shadow-floating);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  pointer-events: none;
}

.p-timeline-tip b {
  color: var(--fg);
  font-weight: 500;
}

.p-timeline-tip .is-err {
  color: var(--err);
}

.p-timeline-tip .is-err b {
  color: var(--err);
}

.p-timeline-tip__time {
  font-size: var(--t-xs);
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}
</style>
