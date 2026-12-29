<script setup lang="ts">
/**
 * Multi-line text input — two-way bound, optionally mono.
 */

import { useFieldLabel } from '@/composables/useFieldLabel'

interface Props {
  modelValue: string
  placeholder?: string
  rows?: number
  mono?: boolean
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  rows: 4,
  mono: false,
})

defineEmits<{ 'update:modelValue': [value: string] }>()

const fieldLabel = useFieldLabel()
</script>

<template>
  <textarea
    :aria-labelledby="$attrs['aria-label'] || $attrs['aria-labelledby'] || false ? undefined : fieldLabel"
    :value="modelValue"
    :placeholder="placeholder"
    :rows="rows"
    :disabled="disabled"
    class="p-textarea"
    :class="{ 'is-mono': mono }"
    @input="$emit('update:modelValue', ($event.target as HTMLTextAreaElement).value)"
  />
</template>

<style scoped>
.p-textarea {
  width: 100%;
  resize: vertical;
  min-height: 60px;
  background: var(--field);
  color: var(--fg);
  border: 1px solid var(--field-line);
  border-radius: var(--r-2);
  padding: 10px 12px;
  font-size: var(--t-base);
  line-height: 1.55;
  outline: none;
  transition:
    background-color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease);
}

.p-textarea.is-mono {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
}

.p-textarea::placeholder {
  color: var(--fg-faint);
}

.p-textarea:hover {
  border-color: var(--line-strong);
}

.p-textarea:focus {
  box-shadow:
    0 0 0 1px var(--focus);
  border-color: var(--focus);
}

.p-textarea:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>
