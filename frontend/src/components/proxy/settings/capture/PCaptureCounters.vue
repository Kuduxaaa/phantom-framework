<script setup lang="ts">
/**
 * What the capture filter has done since the backend started: exchanges
 * relayed but not recorded, by reason, and exchanges lost because the
 * write queue was full. Counters are not persisted.
 */

import { computed } from 'vue'
import type { CaptureCounters } from '@/api/captureTypes'
import { reasonLabel } from '@/utils/captureLimits'

interface Props {
  counters: CaptureCounters | null
}

const props = defineProps<Props>()

const reasons = computed(() =>
  Object.entries(props.counters?.skipped_by_reason ?? {})
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1]),
)
</script>

<template>
  <div class="p-capture-counters" aria-live="polite">
    <span class="p-capture-counters__total">
      <b>{{ (counters?.skipped ?? 0).toLocaleString() }}</b>
      not recorded since start
    </span>

    <span v-for="[reason, count] in reasons" :key="reason" class="p-capture-counters__chip">
      {{ reasonLabel(reason) }} <b>{{ count.toLocaleString() }}</b>
    </span>

    <span v-if="counters?.dropped" class="p-capture-counters__chip is-warn" title="The write queue was full">
      Dropped <b>{{ counters.dropped.toLocaleString() }}</b>
    </span>
  </div>
</template>

<style scoped>
.p-capture-counters {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 10px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-capture-counters b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
  font-variant-numeric: tabular-nums;
}

.p-capture-counters__chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-2);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg-subtle);
}

.p-capture-counters__chip.is-warn {
  color: var(--warn);
}
</style>
