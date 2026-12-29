<script setup lang="ts">
/**
 * Text input — two-way bound via `v-model`. Supports `mono` for code-style.
 */

import { useFieldLabel } from '@/composables/useFieldLabel'

interface Props {
  modelValue: string
  placeholder?: string
  type?: 'text' | 'url' | 'email' | 'number' | 'password'
  mono?: boolean
  size?: 'sm' | 'md'
  autofocus?: boolean
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  type: 'text',
  mono: false,
  size: 'md',
})

defineEmits<{ 'update:modelValue': [value: string] }>()

const fieldLabel = useFieldLabel()
</script>

<template>
  <input
    :aria-labelledby="$attrs['aria-label'] || $attrs['aria-labelledby'] || false ? undefined : fieldLabel"
    :type="type"
    :value="modelValue"
    :placeholder="placeholder"
    :autofocus="autofocus"
    :disabled="disabled"
    class="p-input"
    :class="[`p-input--${size}`, { 'is-mono': mono }]"
    @input="$emit('update:modelValue', ($event.target as HTMLInputElement).value)"
  />
</template>

<style scoped>
.p-input {
  width: 100%;
  background: var(--field);
  color: var(--fg);
  border: 1px solid var(--field-line);
  border-radius: var(--r-2);
  padding: 0 12px;
  font-size: var(--t-base);
  outline: none;
  transition:
    background-color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease);
}

.p-input--sm {
  height: 28px;
  font-size: var(--t-sm);
}

.p-input--md {
  height: 36px;
}

.p-input.is-mono {
  font-family: var(--font-mono);
}

.p-input::placeholder {
  color: var(--fg-faint);
}

.p-input:hover {
  border-color: var(--line-strong);
}

.p-input:focus {
  box-shadow:
    0 0 0 1px var(--focus);
  border-color: var(--focus);
}

.p-input:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>
