<script setup lang="ts">
/**
 * An on/off chip for what an agent may do in this window (share the
 * view, navigate). While on it is only its icon; once off, the word says
 * what is off, amber when that needs attention. A switch to assistive technology; the
 * title explains the current state in a sentence.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'

interface Props {
  on:        boolean
  label:     string
  icon:      IconName
  hint:      string
  warn?:     boolean
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  warn:     false,
  disabled: false,
})

const emit = defineEmits<{ toggle: [value: boolean] }>()
</script>

<template>
  <button
    type="button"
    role="switch"
    class="p-access"
    :class="{ 'is-on': on, 'is-warn': warn && !on }"
    :aria-checked="on"
    :aria-label="label"
    :title="hint"
    :disabled="disabled"
    @click="emit('toggle', !on)"
  >
    <PIcon :name="icon" :size="14" />
    <span v-if="!on">{{ label }}</span>
  </button>
</template>

<style scoped>
.p-access {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex-shrink: 0;
  min-width: 28px;
  height: 28px;
  justify-content: center;
  padding: 0 7px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  color: var(--fg-faint);
  white-space: nowrap;
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease),
    box-shadow var(--dur-fast) var(--ease);
}

.p-access:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-access.is-on {
  color: var(--fg-subtle);
}

.p-access.is-warn {
  color: var(--warn);
}

.p-access:disabled {
  cursor: default;
  opacity: 0.6;
}

.p-access:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}
</style>
