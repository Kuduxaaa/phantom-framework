<script setup lang="ts">
/**
 * One message in a WebSocket session list: direction arrow (↑ sent by
 * the client, ↓ from the server), opcode chip, a one-line preview, size,
 * time since the session opened, and markers for truncated, compressed
 * and fragmented messages.
 */

import { computed } from 'vue'
import type { WsFrame } from '@/api/websocketTypes'
import { formatSize } from '@/utils/captureLimits'
import { maskText } from '@/utils/secrets'
import { directionLabel, framePreview, offsetLabel, opcodeLabel } from '@/utils/websocket'

interface Props {
  frame:    WsFrame
  openedAt: string | null
  active:   boolean
}

const props = defineProps<Props>()

const direction = computed(() => directionLabel(props.frame.direction))
const opcode = computed<string>(() => opcodeLabel(props.frame.opcode))
const preview = computed<string>(() => maskText(framePreview(props.frame)))
</script>

<template>
  <button
    type="button"
    class="p-wsrow"
    :class="[`is-${frame.direction}`, `is-${opcode}`, { 'is-active': active }]"
    :aria-pressed="active"
  >
    <span class="p-wsrow__dir" :title="direction.text">{{ direction.arrow }}</span>
    <span class="p-wsrow__op">{{ opcode }}</span>
    <span class="p-wsrow__preview">{{ preview }}</span>
    <span class="p-wsrow__marks">
      <i v-if="frame.truncated" title="Only the start of the payload was stored">cut</i>
      <i v-if="frame.compressed" :title="frame.inflated ? 'Sent compressed, shown inflated' : 'Sent compressed, kept as sent'">zip</i>
      <i v-if="frame.fragments > 1" :title="`Carried by ${frame.fragments} frames`">×{{ frame.fragments }}</i>
    </span>
    <span class="p-wsrow__size">{{ formatSize(frame.size) }}</span>
    <span class="p-wsrow__time">{{ offsetLabel(frame.observed_at, openedAt) }}</span>
  </button>
</template>

<style scoped>
.p-wsrow {
  display: grid;
  grid-template-columns: 12px 42px minmax(0, 1fr) auto 46px 60px;
  align-items: center;
  gap: 8px;
  width: 100%;
  height: 32px;
  padding: 0 8px;
  border-radius: var(--r-2);
  text-align: left;
  font-size: var(--t-base);
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-wsrow:hover {
  background: var(--hover);
}

.p-wsrow.is-active {
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg);
}

.p-wsrow__dir {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  font-weight: 500;
  text-align: center;
}

.is-client .p-wsrow__dir {
  color: var(--accent);
}

.is-server .p-wsrow__dir {
  color: var(--ok);
}

.p-wsrow__op {
  justify-self: start;
  padding: 1px 6px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  background: var(--surface-3);
}

.is-binary .p-wsrow__op {
  color: var(--note);
}

.is-close .p-wsrow__op {
  color: var(--err);
}

.is-ping .p-wsrow__op,
.is-pong .p-wsrow__op {
  color: var(--fg-faint);
}

.p-wsrow__preview {
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.is-ping .p-wsrow__preview,
.is-pong .p-wsrow__preview {
  color: var(--fg-faint);
}

.p-wsrow__marks {
  display: flex;
  gap: 4px;
}

.p-wsrow__marks i {
  padding: 0 5px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-style: normal;
  color: var(--fg-faint);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-wsrow__size,
.p-wsrow__time {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  text-align: right;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}
</style>
