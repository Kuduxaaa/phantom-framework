<script setup lang="ts">
/**
 * One held item in the Intercept queue: direction, method or status, host,
 * path and the time left before the backend forwards it unchanged.
 */

import PInterceptDirection from './PInterceptDirection.vue'
import type { InterceptItemSummary } from '@/api/types'
import { isUrgent, pathOf, remainingLabel } from '@/utils/interceptQueue'
import { maskUrl } from '@/utils/secrets'

interface Props {
  item:   InterceptItemSummary
  active: boolean
  now:    Date
}

defineProps<Props>()
</script>

<template>
  <button type="button" class="p-intercept__row" :class="{ 'is-active': active }">
    <PInterceptDirection :direction="item.direction" short />

    <span class="p-intercept__row-main">
      <span class="p-intercept__row-top">
        <span class="tok-method" :class="`tok-method-${item.method.toLowerCase()}`">{{ item.method }}</span>
        <span v-if="item.status_code" class="tok-status" :class="`tok-status-${String(item.status_code)[0]}`">{{ item.status_code }}</span>
        <span class="p-intercept__host">{{ item.host }}</span>
      </span>
      <span class="p-intercept__path">{{ maskUrl(pathOf(item.url)) }}</span>
    </span>

    <span class="p-intercept__timer" :class="{ 'is-urgent': isUrgent(item.expires_at, now) }">{{ remainingLabel(item.expires_at, now) }}</span>
  </button>
</template>

<style scoped>
.p-intercept__row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 10px;
  border-radius: var(--r-3);
  text-align: left;
  transition:
    background-color var(--dur-fast) var(--ease),
    box-shadow var(--dur) var(--ease);
}

.p-intercept__row:hover {
  background: var(--hover);
}

.p-intercept__row.is-active {
  background: var(--surface-3);
  box-shadow:
    0 0 0 1px var(--line-strong),
    0 2px 6px var(--shade-2);
}

.p-intercept__row-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-intercept__row-top {
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
}

.p-intercept__host {
  font-family: var(--font-sans);
  font-size: var(--t-base);
  color: var(--fg-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-intercept__path {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-intercept__timer {
  flex-shrink: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}

.p-intercept__timer.is-urgent {
  color: var(--warn);
}
</style>
