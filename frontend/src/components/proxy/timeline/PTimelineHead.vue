<script setup lang="ts">
/**
 * Header of the timeline chart card: title, the focused time range and
 * whether it is a selection or a zoom, the legend, and the zoom actions.
 */

import PButton from '@/components/atoms/PButton.vue'
import { clockLabel, type TimelineRange } from '@/utils/timeline'

interface Props {
  focus:     TimelineRange
  view:      TimelineRange | null
  selection: TimelineRange | null
}

defineProps<Props>()

const emit = defineEmits<{ zoom: []; reset: [] }>()
</script>

<template>
  <header class="p-timeline-head">
    <div>
      <div class="p-timeline-head__title">Requests over time</div>
      <div class="p-timeline-head__sub">
        {{ clockLabel(focus.start, true) }} – {{ clockLabel(focus.end, true) }}
        <template v-if="selection"> · selection</template>
        <template v-else-if="view"> · zoomed</template>
      </div>
    </div>

    <div class="p-timeline-head__legend">
      <span><i class="is-ok" />Success</span>
      <span><i class="is-err" />Errors</span>
      <span><i class="is-lat" />Avg latency</span>
    </div>

    <div class="p-timeline-head__actions">
      <PButton v-if="selection" size="sm" variant="secondary" @click="emit('zoom')">Zoom to selection</PButton>
      <PButton v-if="view || selection" size="sm" variant="ghost" @click="emit('reset')">Reset</PButton>
    </div>
  </header>
</template>

<style scoped>
.p-timeline-head {
  display: flex;
  align-items: flex-start;
  gap: 24px;
  margin-bottom: 10px;
}

.p-timeline-head__title {
  font-family: var(--font-display);
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-timeline-head__sub {
  margin-top: 3px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}

.p-timeline-head__legend {
  display: flex;
  gap: 14px;
  margin-top: 3px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-timeline-head__legend span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.p-timeline-head__legend i {
  width: 8px;
  height: 8px;
  border-radius: 2px;
}

.p-timeline-head__legend .is-ok {
  background: var(--fg-muted);
}

.p-timeline-head__legend .is-err {
  background: var(--err);
}

.p-timeline-head__legend .is-lat {
  border-radius: 50%;
  background: var(--accent);
}

.p-timeline-head__actions {
  display: flex;
  gap: 6px;
  margin-left: auto;
}
</style>
