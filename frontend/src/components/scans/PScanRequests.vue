<script setup lang="ts">
/**
 * The requests of a scan as they go out, newest first: when, what, the
 * answer, and for the research why it was sent. The list holds still
 * while the pointer or the keyboard is in it, so a row can be read and
 * opened; a recorded one opens in the history.
 */

import { computed, ref } from 'vue'
import type { SentRequest } from '@/api/trafficTypes'
import { useOpenObject } from '@/composables/useOpenObject'
import { t } from '@/i18n'
import { formatBytes } from '@/utils/format'
import { answerTone, pathOf } from '@/utils/scanSite'
import { checkTitle, isBuiltIn } from '@/utils/scanStages'

interface Props {
  requests: SentRequest[]
  why:      Map<number, string>
  empty:    string
}

const props = defineProps<Props>()

const open = useOpenObject()

const SHOWN = 150

const held = ref<SentRequest[] | null>(null)

const latest = computed<SentRequest[]>(() => props.requests.slice(-SHOWN).reverse())
const rows = computed<SentRequest[]>(() => held.value ?? latest.value)
const waiting = computed<number>(() => (held.value ? props.requests.filter((row) => row.n > (held.value?.[0]?.n ?? 0)).length : 0))

/**
 * Stop the list for reading, once there is something to read.
 */
function hold(): void {
  held.value = latest.value.length ? latest.value : null
}

const clock = (row: SentRequest): string => new Date(row.ts * 1000).toLocaleTimeString('en-GB')
const reason = (row: SentRequest): string | undefined => (row.flow_id === null ? undefined : props.why.get(row.flow_id))
const stage = (row: SentRequest): string => (['crawler', 'signature', 'research'].includes(row.stage) ? t(`scans.live.stage.${row.stage as 'crawler' | 'signature' | 'research'}`) : isBuiltIn(row.stage) ? checkTitle(row.stage) : row.stage)
</script>

<template>
  <div class="p-scan-sent" @pointerenter="hold" @pointermove.passive="held ?? hold()" @pointerleave="held = null" @focusin="held ?? hold()" @focusout="held = null">
    <p v-if="!rows.length" class="p-scan-sent__empty">{{ empty }}</p>
    <component
      :is="row.flow_id === null ? 'div' : 'button'"
      v-for="row in rows"
      :key="row.n"
      class="p-scan-sent__row"
      :type="row.flow_id === null ? undefined : 'button'"
      :title="row.flow_id === null ? row.url : t('scans.live.open')"
      @click="row.flow_id !== null && open('flow', row.flow_id)"
    >
      <time>{{ clock(row) }}</time>
      <span class="p-scan-sent__stage">{{ stage(row) }}</span>
      <b>{{ row.method }}</b>
      <span class="p-scan-sent__what"><code>{{ pathOf(row.url) }}</code><small v-if="reason(row)">{{ reason(row) }}</small></span>
      <span class="p-scan-sent__status" :class="`is-${answerTone(row.status)}`">{{ row.status ?? t('scans.live.noAnswer') }}</span>
      <span class="p-scan-sent__size">{{ formatBytes(row.size) }}</span>
      <span class="p-scan-sent__took">{{ row.duration_ms }} ms</span>
    </component>
    <p v-if="waiting" class="p-scan-sent__held" aria-live="off">{{ t('scans.live.held', { count: waiting }) }}</p>
  </div>
</template>

<style scoped>
.p-scan-sent {
  position: relative;
  height: 100%;
  overflow: auto;
  padding: 6px 8px;
  font-size: var(--t-base);
}

.p-scan-sent__row {
  display: grid;
  grid-template-columns: 62px 112px 52px minmax(0, 1fr) 44px 64px 64px;
  align-items: baseline;
  gap: 12px;
  width: 100%;
  padding: 5px 8px;
  border-radius: var(--r-2);
  text-align: left;
  animation: p-scan-sent-in var(--dur-slow) var(--ease-out);
}

button.p-scan-sent__row:hover {
  background: var(--hover);
}

button.p-scan-sent__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-scan-sent time,
.p-scan-sent__stage,
.p-scan-sent__size,
.p-scan-sent__took {
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-scan-sent__size,
.p-scan-sent__took,
.p-scan-sent__status {
  text-align: right;
}

.p-scan-sent b,
.p-scan-sent code,
.p-scan-sent__status {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 400;
}

.p-scan-sent b {
  color: var(--fg-subtle);
}

.p-scan-sent__what {
  min-width: 0;
}

.p-scan-sent code {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--fg);
}

.p-scan-sent small {
  display: block;
  margin-top: 2px;
  font-size: var(--t-base);
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-scan-sent__status.is-ok {
  color: var(--ok);
}

.p-scan-sent__status.is-moved {
  color: var(--fg-subtle);
}

.p-scan-sent__status.is-refused {
  color: var(--warn);
}

.p-scan-sent__status.is-failed {
  color: var(--err);
}

.p-scan-sent__empty {
  margin: 0;
  padding: 10px 8px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-scan-sent__held {
  position: sticky;
  bottom: 4px;
  width: max-content;
  margin: 0 auto;
  padding: 4px 12px;
  border-radius: var(--r-2);
  background: var(--active);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  backdrop-filter: blur(8px);
}

@keyframes p-scan-sent-in {
  from {
    opacity: 0;
    background: var(--hover);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-scan-sent__row {
    animation: none;
  }
}

.p-scan-sent__stage {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@container (max-width: 760px) {
  .p-scan-sent__row {
    grid-template-columns: 48px minmax(0, 1fr) 40px;
  }

  .p-scan-sent time,
  .p-scan-sent__stage,
  .p-scan-sent__size,
  .p-scan-sent__took {
    display: none;
  }
}
</style>
