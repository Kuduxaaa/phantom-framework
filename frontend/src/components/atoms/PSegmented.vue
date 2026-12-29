<script setup lang="ts" generic="T extends string">
/**
 * A segmented control: a small set of mutually exclusive choices shown
 * side by side, the chosen one raised. Bound with `v-model`.
 */

interface Option<V extends string> {
  value: V
  label: string
  hint?: string
}

interface Props {
  options:   Option<T>[]
  label:     string
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  disabled: false,
})

const model = defineModel<T>({ required: true })
</script>

<template>
  <div class="p-segmented" role="radiogroup" :aria-label="label">
    <button
      v-for="option in options"
      :key="option.value"
      type="button"
      role="radio"
      :aria-checked="model === option.value"
      :title="option.hint"
      :disabled="disabled"
      :class="{ 'is-on': model === option.value }"
      @click="model = option.value"
    >
      {{ option.label }}
    </button>
  </div>
</template>

<style scoped>
.p-segmented {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 2px;
  padding: 2px;
  border-radius: var(--r-2);
  background: transparent;
}

.p-segmented button {
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease),
    box-shadow var(--dur-fast) var(--ease);
}

.p-segmented button:hover:not(:disabled) {
  color: var(--fg);
}

.p-segmented button.is-on {
  color: var(--fg);
  background: var(--active);
}

.p-segmented button:disabled {
  cursor: default;
}

@media (max-width: 639.98px) {
  .p-segmented {
    flex-wrap: nowrap;
    flex-shrink: 0;
    max-width: 100%;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .p-segmented button {
    flex-shrink: 0;
    white-space: nowrap;
  }
}
</style>
