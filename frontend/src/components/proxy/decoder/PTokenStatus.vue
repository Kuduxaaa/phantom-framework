<script setup lang="ts">
/**
 * Whether a token is valid right now, with a live countdown to its next
 * change (expiry, or the start of validity) and the algorithm notes.
 * Computed in the browser from the claims; nothing is verified or sent.
 */

import { computed, onBeforeUnmount, ref } from 'vue'
import { duration, expiry, headerNotes } from '@/utils/decoder/jwt'

interface Props {
  header:  Record<string, unknown>
  payload: unknown
}

const props = defineProps<Props>()

const now = ref<number>(Math.floor(Date.now() / 1000))
const timer = window.setInterval(() => (now.value = Math.floor(Date.now() / 1000)), 1000)

onBeforeUnmount(() => window.clearInterval(timer))

const state = computed(() => expiry(props.payload, now.value))
const notes = computed(() => headerNotes(props.header))
const alg = computed<string>(() => String(props.header.alg ?? 'unknown'))

const text = computed<string>(() => {
  const { state: kind, seconds } = state.value

  if (kind === 'valid') {
    return `Valid, expires in ${duration(seconds ?? 0)}`
  }

  if (kind === 'expired') {
    return `Expired ${duration(seconds ?? 0)} ago`
  }

  if (kind === 'not-yet') {
    return `Not valid yet, starts in ${duration(seconds ?? 0)}`
  }

  return 'No expiry claim'
})
</script>

<template>
  <div class="p-tstatus">
    <div class="p-tstatus__row">
      <span class="p-tstatus__pill" :class="`is-${state.state}`">
        <i />
        {{ text }}
      </span>
      <span class="p-tstatus__alg" :class="{ 'is-none': alg.toLowerCase() === 'none' }">alg {{ alg }}</span>
    </div>

    <ul v-if="notes.length" class="p-tstatus__notes">
      <li v-for="note in notes" :key="note.text" :class="`is-${note.level}`">{{ note.text }}</li>
    </ul>
  </div>
</template>

<style scoped>
.p-tstatus {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-tstatus__row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.p-tstatus__pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-1);
  font-size: var(--t-base);
  font-weight: 500;
  font-variant-numeric: tabular-nums;
}

.p-tstatus__pill i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: currentColor;
}

.p-tstatus__pill.is-valid {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 12%, transparent);
}

.p-tstatus__pill.is-expired {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 12%, transparent);
}

.p-tstatus__pill.is-not-yet {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 12%, transparent);
}

.p-tstatus__pill.is-no-expiry {
  color: var(--fg-subtle);
  background: var(--surface-3);
}

.p-tstatus__alg {
  padding: 4px 10px;
  border-radius: var(--r-2);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-tstatus__alg.is-none {
  color: var(--err);
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--err) 50%, transparent);
}

.p-tstatus__notes {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-tstatus__notes li {
  padding: 8px 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
  background: var(--surface-3);
}

.p-tstatus__notes li.is-danger {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}
</style>
