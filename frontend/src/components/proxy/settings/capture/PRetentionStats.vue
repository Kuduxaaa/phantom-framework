<script setup lang="ts">
/**
 * What the active workspace's history holds: flows, stored body bytes, the
 * oldest and newest recording, where flows came from, and how many are
 * annotated (kept by retention unless included).
 */

import { computed } from 'vue'
import type { FlowStats } from '@/api/captureTypes'
import { formatSize } from '@/utils/captureLimits'
import { fmtRel } from '@/utils/time'

interface Props {
  stats: FlowStats | null
}

const props = defineProps<Props>()

const sources = computed(() => Object.entries(props.stats?.by_source ?? {}).filter(([, count]) => count > 0))

function when(value: string | null): string {
  return value ? fmtRel(new Date(value)) : '—'
}
</script>

<template>
  <dl v-if="stats" class="p-retention-stats">
    <div>
      <dt>Flows</dt>
      <dd>{{ stats.flows.toLocaleString() }}</dd>
      <dd class="is-note">{{ sources.map(([source, count]) => `${count.toLocaleString()} ${source}`).join(' · ') || 'none yet' }}</dd>
    </div>

    <div>
      <dt>Stored bodies</dt>
      <dd>{{ formatSize(stats.body_bytes) }}</dd>
      <dd class="is-note">
        {{ formatSize(stats.request_body_bytes) }} sent · {{ formatSize(stats.response_body_bytes) }} received
        <template v-if="stats.websocket_sessions"> · {{ formatSize(stats.frame_bytes ?? 0) }} in {{ stats.websocket_sessions.toLocaleString() }} WebSocket {{ stats.websocket_sessions === 1 ? 'session' : 'sessions' }}</template>
      </dd>
    </div>

    <div>
      <dt>Span</dt>
      <dd class="is-text">{{ when(stats.oldest_at) }}</dd>
      <dd class="is-note">newest {{ when(stats.newest_at) }}</dd>
    </div>

    <div>
      <dt>Annotated</dt>
      <dd>{{ stats.annotated.toLocaleString() }}</dd>
      <dd class="is-note">bookmarked, tagged or noted</dd>
    </div>
  </dl>

  <div v-else class="p-retention-stats__loading" role="status" aria-busy="true" aria-label="Loading"><span class="phantom-skeleton" aria-hidden="true" /></div>
</template>

<style scoped>
.p-retention-stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 4px 20px;
  margin: 0;
}

.p-retention-stats div {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.p-retention-stats dt {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-retention-stats dd {
  margin: 2px 0 0;
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 600;
  letter-spacing: -0.01em;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-retention-stats dd.is-text {
  font-size: var(--t-lg);
  line-height: 1.7;
}

.p-retention-stats .is-note {
  margin: 0;
  font-weight: 400;
  letter-spacing: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-retention-stats__loading span {
  display: block;
  height: 64px;
  border-radius: var(--r-3);
}
</style>
