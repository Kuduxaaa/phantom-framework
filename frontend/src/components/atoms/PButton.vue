<script setup lang="ts">
/**
 * Buttons across all surfaces.
 *
 * Variants:
 *   - primary   → high-contrast (foreground on background)
 *   - accent    → vermillion brand action
 *   - secondary → outlined surface button
 *   - ghost     → transparent, hover-tinted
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
  gap: 6px;
  font-size: var(--t-base);
  font-weight: 500;
  border-radius: var(--r-2);
  border: 1px solid transparent;
  white-space: nowrap;
  transition:
    background var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease),
    transform var(--dur-fast) var(--ease-out);
}

.p-button:active:not(:disabled) {
  transform: scale(0.97);
}

.p-button--sm {
  height: 30px;
  padding: 0 11px;
}

.p-button--md {
  height: 34px;
  padding: 0 14px;
}

.p-button--primary {
  background: var(--fg);
  color: var(--bg);
  border-color: var(--fg);
}

.p-button--accent {
  background: var(--fg);
  color: var(--bg);
  border-color: var(--fg);
}

.p-button--accent:hover {
  background: color-mix(in srgb, var(--fg) 86%, var(--bg));
}

.p-button--secondary {
  background: var(--surface-2);
  color: var(--fg);
  border-color: transparent;
}

.p-button--secondary:hover {
  background: var(--surface-3);
}

.p-button--ghost {
  color: var(--fg-muted);
}

.p-button--ghost:hover,
.p-button--ghost.is-active {
  background: var(--hover);
  color: var(--fg);
}

.p-button--ghost.is-active {
  background: var(--active);
}

.p-button:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
</style>
