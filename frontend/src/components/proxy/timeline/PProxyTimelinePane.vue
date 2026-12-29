<script setup lang="ts">
/**
 * Timeline of the loaded HTTP history.
 *
 * Requests are bucketed over the visible time window and drawn as stacked
 * bars (successful, errors) with the average latency as a line. The wheel
 * zooms around the pointer, dragging selects a time range, and hovering a
 * bucket shows its numbers. Summary figures and the host table follow the
 * selected range, or the visible window when nothing is selected. While
 * older requests are not loaded it says how many it covers.
 */

import { computed } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PTimelineChart from './PTimelineChart.vue'
import PTimelineHead from './PTimelineHead.vue'
import PTimelineHosts from './PTimelineHosts.vue'
import PTimelineStats from './PTimelineStats.vue'
import { useTimeline } from '@/composables/useTimeline'
import { useProxyStore } from '@/stores/proxy'

const proxy = useProxyStore()

const total = computed<number>(() => proxy.hosts.reduce((sum, host) => sum + host.count, 0))

const { view, selection, extent, windowRange, focus, buckets, stats, hosts, zoomToSelection, resetView } = useTimeline(() => proxy.items)
</script>

<template>
  <div v-if="!proxy.items.length" class="p-timeline__empty">
    <PEmptyTorii title="No traffic to chart" hint="The timeline fills in as the proxy captures requests here." />
  </div>

  <div v-else class="p-timeline">
    <section class="p-timeline__card">
      <PTimelineHead :focus="focus" :view="view" :selection="selection" @zoom="zoomToSelection" @reset="resetView" />

      <PTimelineChart v-model:view="view" v-model:selection="selection" :buckets="buckets" :window-range="windowRange" :extent="extent" />

      <p class="p-timeline__hint">
        Scroll to zoom · drag to select a range
        <template v-if="!proxy.exhausted">
          · latest {{ proxy.items.length.toLocaleString() }}<template v-if="total > proxy.items.length"> of {{ total.toLocaleString() }}</template> requests
          <button type="button" :disabled="proxy.loading" @click="proxy.loadOlder()">Load older</button>
        </template>
      </p>
    </section>

    <PTimelineStats :stats="stats" />

    <PTimelineHosts :hosts="hosts" />
  </div>
</template>

<style scoped>
.p-timeline {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 18px 20px 24px;
}

.p-timeline__empty {
  flex: 1;
  display: flex;
}

.p-timeline__empty > * {
  flex: 1;
}

.p-timeline__card {
  padding: 16px 18px;
  border-radius: var(--r-4);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-timeline__hint {
  margin: 6px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-timeline__hint button {
  color: var(--fg-muted);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-timeline__hint button:hover {
  color: var(--fg);
}
</style>
