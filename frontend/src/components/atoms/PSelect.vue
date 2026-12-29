<script setup lang="ts">
/**
 * Native `<select>` styled to match the Phantom design system.
 *
 * Two-way bound; options are `{ value, label }` pairs. `label` names the
 * field for assistive technology when no visible label wraps it.
 */

import { useFieldLabel } from '@/composables/useFieldLabel'
import PIcon from './PIcon.vue'

export interface SelectOption {
  value: string
  label: string
}

interface Props {
  modelValue: string
  options: SelectOption[]
  size?: 'sm' | 'md'
  disabled?: boolean
  label?: string
}

withDefaults(defineProps<Props>(), {
  size: 'md',
})

defineEmits<{ 'update:modelValue': [value: string] }>()

const fieldLabel = useFieldLabel()
</script>

<template>
  <span class="p-select" :class="`p-select--${size}`">
    <select
      :aria-labelledby="$attrs['aria-label'] || $attrs['aria-labelledby'] || label ? undefined : fieldLabel"
      :value="modelValue"
      :disabled="disabled"
      :aria-label="label"
      class="p-select__field"
      @change="$emit('update:modelValue', ($event.target as HTMLSelectElement).value)"
    >
      <option v-for="opt in options" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
    </select>
    <PIcon name="chevron-down" :size="11" class="p-select__icon" />
  </span>
</template>

<style scoped>
.p-select {
  position: relative;
  display: inline-flex;
  align-items: center;
}

.p-select__field {
  appearance: none;
  width: 100%;
  background: var(--field);
  color: var(--fg);
  border: 1px solid var(--field-line);
  border-radius: var(--r-2);
  padding: 0 30px 0 12px;
  font-size: var(--t-base);
  outline: none;
  cursor: pointer;
  transition:
    background-color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease);
}

.p-select--sm .p-select__field {
  height: 28px;
  font-size: var(--t-sm);
  padding-right: 24px;
}

.p-select--md .p-select__field {
  height: 36px;
}

.p-select__field:hover {
  border-color: var(--line-strong);
}

.p-select__field:focus {
  box-shadow:
    0 0 0 1px var(--focus);
  border-color: var(--focus);
}

.p-select__icon {
  position: absolute;
  right: 8px;
  color: var(--fg-subtle);
  pointer-events: none;
}
</style>
