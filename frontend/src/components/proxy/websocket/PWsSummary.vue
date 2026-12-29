<script setup lang="ts">
/**
 * Header of a WebSocket session: open or closed (with the close code,
 * reason and who closed), duration, messages and bytes per direction,
 * negotiated extensions and subprotocol, dropped messages and any
 * capture error.
 */

import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { WsSessionSummary } from '@/api/websocketTypes'
import { formatSize } from '@/utils/captureLimits'
import { closeLabel, directionTotals, sessionDuration } from '@/utils/websocket'

interface Props {
  summary: WsSessionSummary
}

const props = defineProps<Props>()

const now = ref<number>(Date.now())

let ticker: number | undefined

const open = computed<boolean>(() => !props.summary.closed_at)
const totals = computed(() => directionTotals(props.summary))
const duration = computed<string>(() => sessionDuration(props.summary, now.value))

const closedBy = computed<string>(() => {
  if (props.summary.closed_by === 'client') return 'by the client'
  if (props.summary.closed_by === 'server') return 'by the server'

  return ''
})

onMounted(() => {
  ticker = window.setInterval(() => {
    if (open.value) {
      now.value = Date.now()
    }
  }, 1000)
})

onBeforeUnmount(() => window.clearInterval(ticker))
</script>

<template>
  <header class="p-wssum">
    <div class="p-wssum__state" :class="{ 'is-open': open }">
      <span class="p-wssum__dot" />
      <template v-if="open">Open · {{ duration }}</template>
      <template v-else>Closed {{ closedBy }} · {{ closeLabel(summary.close_code) }}<template v-if="summary.close_reason"> · {{ summary.close_reason }}</template> · lasted {{ duration }}</template>
    </div>

    <dl class="p-wssum__figures">
      <div><dt>↑ Sent</dt><dd>{{ totals.client }}</dd></div>
      <div><dt>↓ Received</dt><dd>{{ totals.server }}</dd></div>
      <div><dt>Stored</dt><dd>{{ formatSize(summary.stored_bytes) }}</dd></div>
      <div v-if="summary.dropped_frames"><dt>Not recorded</dt><dd class="is-warn">{{ summary.dropped_frames.toLocaleString() }}</dd></div>
      <div v-if="summary.extensions"><dt>Extensions</dt><dd class="is-mono">{{ summary.extensions }}</dd></div>
      <div v-if="summary.protocol"><dt>Protocol</dt><dd class="is-mono">{{ summary.protocol }}</dd></div>
    </dl>

    <p v-if="summary.error" class="p-wssum__error">Capture stopped: {{ summary.error }}</p>
  </header>
</template>

<style scoped>
.p-wssum {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-wssum__state {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-wssum__dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.is-open .p-wssum__dot {
  background: var(--ok);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 22%, transparent);
  animation: p-wssum-pulse 1.6s var(--ease) infinite;
}

.p-wssum__figures {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 24px;
  margin: 0;
}

.p-wssum__figures dt {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-wssum__figures dd {
  margin: 2px 0 0;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-wssum__figures dd.is-warn {
  color: var(--warn);
}

.p-wssum__error {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

@keyframes p-wssum-pulse {
  50% {
    box-shadow: 0 0 0 5px color-mix(in srgb, var(--ok) 8%, transparent);
  }
}
</style>
