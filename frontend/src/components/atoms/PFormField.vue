<script setup lang="ts">
/**
 * Form field wrapper — label, optional hint (or the problem with what was
 * typed, shown in its place), and the bound input as a slot.
 *
 * Use inside modal bodies and editor cards for consistent label/spacing rhythm.
 * The label names the input atoms inside (`useFieldLabel`).
 */

import { provideFieldLabel } from '@/composables/useFieldLabel'

interface Props {
  label: string
  hint?: string
  problem?: string
  required?: boolean
}

defineProps<Props>()

const labelId = provideFieldLabel()
</script>

<template>
  <div class="p-form-field">
    <div class="p-form-field__label-row">
      <span :id="labelId" class="p-form-field__label">
        {{ label }}<span v-if="required" class="p-form-field__required">*</span>
      </span>
      <span v-if="$slots.action" class="p-form-field__action">
        <slot name="action" />
      </span>
    </div>
    <slot />
    <span v-if="problem" class="p-form-field__hint is-problem" role="alert">{{ problem }}</span>
    <span v-else-if="hint" class="p-form-field__hint">{{ hint }}</span>
  </div>
</template>

<style scoped>
.p-form-field {
  display: grid;
  gap: 8px;
}

.p-form-field__label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.p-form-field__label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-form-field__required {
  color: var(--accent);
  margin-left: 2px;
}

.p-form-field__hint {
  font-size: var(--t-xs);
  color: var(--fg-faint);
  line-height: 1.5;
}

.p-form-field__hint.is-problem {
  color: var(--err);
}
</style>
