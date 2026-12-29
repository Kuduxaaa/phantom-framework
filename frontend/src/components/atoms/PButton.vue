<script setup lang="ts">
/**
 * Buttons across all surfaces.
 *
 * Variants:
 *   - primary, accent → the one action a view is about, in full ink
 *   - secondary       → any other action, on a quiet fill
 *   - ghost           → text until it is pointed at
 *
 * A press darkens the button and never moves it. A disabled one loses
 * its fill, so it can't be read as a dimmer version of an active one.
 */

interface Props {
  variant?: 'primary' | 'accent' | 'secondary' | 'ghost'
  size?: 'sm' | 'md'
  active?: boolean
  type?: 'button' | 'submit' | 'reset'
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  variant: 'ghost',
  size: 'sm',
  type: 'button',
})
</script>

<template>
  <button
    :type="type"
    :disabled="disabled"
    class="p-button"
    :class="[`p-button--${variant}`, `p-button--${size}`, { 'is-active': active }]"
  >
    <slot name="icon" />
    <slot />
  </button>
</template>

<style scoped>
.p-button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  font-size: var(--t-base);
  font-weight: 500;
  border-radius: var(--r-2);
  white-space: nowrap;
  transition:
    background-color var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease);
}

.p-button--sm {
  height: var(--ctl-sm);
  padding: 0 11px;
}

.p-button--md {
  height: var(--ctl);
  padding: 0 14px;
}

.p-button--primary,
.p-button--accent {
  background: var(--fg);
  color: var(--bg);
}

:is(.p-button--primary, .p-button--accent):hover {
  background: color-mix(in srgb, var(--fg) 88%, var(--bg));
}

:is(.p-button--primary, .p-button--accent):active {
  background: color-mix(in srgb, var(--fg) 76%, var(--bg));
}

.p-button--secondary {
  background: var(--fill-3);
  color: var(--fg);
}

.p-button--secondary:hover {
  background: var(--fill-5);
}

.p-button--secondary:active {
  background: var(--fill-3);
}

.p-button--ghost {
  color: var(--fg-muted);
}

.p-button--ghost:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-button--ghost:active,
.p-button--ghost.is-active {
  background: var(--active);
  color: var(--fg);
}

.p-button:disabled {
  background: var(--fill-1);
  color: var(--fg-disabled);
  cursor: not-allowed;
}

.p-button--ghost:disabled {
  background: none;
}
</style>
