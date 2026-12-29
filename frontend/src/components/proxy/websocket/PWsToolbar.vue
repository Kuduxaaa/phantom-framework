<script setup lang="ts">
/**
 * Filters of a session's message list: direction, message types and a
 * search over the stored payloads, with the shown count and the export
 * menu. The backend evaluates every filter.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PWsExportMenu from './PWsExportMenu.vue'
import type { FrameOpcode } from '@/api/websocketTypes'
import type { WsFramesState } from '@/composables/useWsFrames'
import { OPCODES } from '@/utils/websocket'

interface Props {
  state:  WsFramesState
  flowId: number
}

const props = defineProps<Props>()

const DIRECTIONS = [
  { value: 'all' as const,    label: 'All' },
  { value: 'client' as const, label: '↑ Sent' },
  { value: 'server' as const, label: '↓ Received' },
]

function toggle(opcode: FrameOpcode): void {
  const next = new Set(props.state.opcodes.value)

  if (next.has(opcode)) {
    next.delete(opcode)
  } else {
    next.add(opcode)
  }

  props.state.opcodes.value = next
}
</script>

<template>
  <div class="p-wstools">
    <PSegmented v-model="state.direction.value" :options="DIRECTIONS" label="Direction" />

    <div class="p-wstools__ops" role="group" aria-label="Message types">
      <button
        v-for="opcode in OPCODES"
        :key="opcode"
        type="button"
        :class="{ 'is-on': state.opcodes.value.has(opcode) }"
        :aria-pressed="state.opcodes.value.has(opcode)"
        @click="toggle(opcode)"
      >
        {{ opcode }}
      </button>
    </div>

    <label class="p-wstools__search">
      <PIcon name="search" :size="12" />
      <input v-model="state.search.value" type="search" placeholder="Search payloads" autocomplete="off" spellcheck="false" aria-label="Search payloads" />
    </label>

    <span class="p-wstools__count">
      {{ state.frames.value.length.toLocaleString() }}{{ state.exhausted.value ? '' : '+' }}
      {{ state.frames.value.length === 1 && state.exhausted.value ? 'message' : 'messages' }}
    </span>

    <PWsExportMenu :flow-id="flowId" :filters="state.filters.value" />
  </div>
</template>

<style scoped>
.p-wstools {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 10px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-wstools__ops {
  display: flex;
  gap: 2px;
}

.p-wstools__ops button {
  height: 26px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-wstools__ops button:hover {
  color: var(--fg);
}

.p-wstools__ops button.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-wstools__search {
  flex: 1;
  min-width: 140px;
  display: flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  color: var(--fg-faint);
}

.p-wstools__search:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-wstools__search input {
  flex: 1;
  min-width: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-wstools__count {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
