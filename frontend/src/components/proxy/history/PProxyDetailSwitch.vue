<script setup lang="ts">
/**
 * The parts of an exchange as plain tabs: Request, Response (with its
 * status), Cookies (when there are any) and Messages for a WebSocket
 * session.
 */

import { computed } from 'vue'

type View = 'request' | 'response' | 'cookies' | 'messages'

interface Props {
  active:   View
  status:   number
  cookies:  number
  messages: number | null
}

const props = defineProps<Props>()

const view = defineModel<View>('view', { required: true })

const tabs = computed(() => [
  { id: 'request' as const,  label: 'Request',  note: '',                                       tone: '' },
  { id: 'response' as const, label: 'Response', note: props.status ? String(props.status) : '', tone: `tok-status-${String(props.status)[0]}` },
  ...(props.active === 'cookies' ? [{ id: 'cookies' as const, label: 'Cookies', note: String(props.cookies), tone: '' }] : []),
  ...(props.messages !== null ? [{ id: 'messages' as const, label: 'Messages', note: props.messages.toLocaleString(), tone: '' }] : []),
])
</script>

<template>
  <div class="p-parts" role="tablist" aria-label="Exchange part">
    <button v-for="tab in tabs" :key="tab.id" type="button" role="tab" class="p-parts__tab" :class="{ 'is-active': active === tab.id }" :aria-selected="active === tab.id" @click="view = tab.id">
      {{ tab.label }}
      <span v-if="tab.note" :class="tab.tone">{{ tab.note }}</span>
    </button>
  </div>
</template>

<style scoped>
.p-parts {
  display: flex;
  align-items: center;
  gap: 16px;
}

.p-parts__tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease);
}

.p-parts__tab:hover,
.p-parts__tab.is-active {
  color: var(--fg);
}

.p-parts__tab span {
  font-size: var(--t-sm);
  font-variant-numeric: tabular-nums;
}

.p-parts__tab:not(.is-active) span {
  opacity: 0.7;
}
</style>
