<script setup lang="ts">
/**
 * Pill switch in the proxy header (capture, intercept).
 *
 * A status dot and the state in the default slot; the action it takes is
 * the tooltip and shows on hover. `on` lights the dot; `other` marks it as running
 * somewhere else.
 */

interface Props {
  on:        boolean
  other?:    boolean
  disabled?: boolean
  title:     string
  action:    string
}

withDefaults(defineProps<Props>(), {
  other:    false,
  disabled: false,
})

const emit = defineEmits<{ toggle: [] }>()
</script>

<template>
  <button
    type="button"
    class="p-proxy-head__capture"
    :class="{ 'is-on': on, 'is-other': other }"
    :disabled="disabled"
    :title="title"
    @click="emit('toggle')"
  >
    <span class="p-proxy-head__dot" />
    <slot />
    <span class="p-proxy-head__action">{{ action }}</span>
  </button>
</template>

<style scoped>
.p-proxy-head__capture {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
  height: 30px;
  padding: 0 10px;
  border-radius: var(--r-2);
  white-space: nowrap;
  font-size: 13px;
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-proxy-head__capture:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-proxy-head__capture:disabled {
  opacity: 0.6;
  cursor: default;
}

.p-proxy-head__capture.is-on {
  color: var(--fg);
}

.p-proxy-head__dot {
  position: relative;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.is-other .p-proxy-head__dot {
  background: var(--warn);
}

.is-on .p-proxy-head__dot {
  background: var(--ok);
}

.p-proxy-head__action {
  display: none;
  color: var(--fg-faint);
}

.p-proxy-head__capture:hover .p-proxy-head__action,
.p-proxy-head__capture:focus-visible .p-proxy-head__action {
  display: inline;
}
</style>
