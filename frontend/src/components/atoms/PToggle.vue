<script setup lang="ts">
/**
 * Two-state toggle (on/off). Two-way bound via `v-model`.
 */

interface Props {
  modelValue: boolean
  disabled?: boolean
}

defineProps<Props>()

defineEmits<{ 'update:modelValue': [value: boolean] }>()
</script>

<template>
  <button
    type="button"
    role="switch"
    :aria-checked="modelValue"
    :disabled="disabled"
    class="p-toggle"
    :class="{ 'is-on': modelValue }"
    @click="$emit('update:modelValue', !modelValue)"
  >
    <span class="p-toggle__knob" />
  </button>
</template>

<style scoped>
.p-toggle {
  width: 30px;
  height: 18px;
  border-radius: var(--r-full);
  padding: 2px;
  background: var(--fill-6);
  display: inline-flex;
  align-items: center;
  justify-content: flex-start;
  transition: background var(--dur-fast) var(--ease);
  position: relative;
}

.p-toggle::after {
  content: '';
  position: absolute;
  inset: -7px -4px;
}

.p-toggle.is-on {
  background: var(--fg);
  justify-content: flex-end;
}

.p-toggle.is-on .p-toggle__knob {
  background: var(--bg);
}

.p-toggle__knob {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  background: var(--knob);
}

.p-toggle:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}
</style>
