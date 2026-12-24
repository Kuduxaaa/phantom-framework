<script setup lang="ts">
/**
 * An agent's picture: its icon on a quiet tile, with a ring while it works.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'

interface Props {
  icon:     string
  size?:    number
  working?: boolean
}

withDefaults(defineProps<Props>(), { size: 34, working: false })
</script>

<template>
  <span class="p-face" :class="{ 'is-working': working }" :style="{ width: `${size}px`, height: `${size}px`, borderRadius: `${Math.round(size * 0.3)}px` }" aria-hidden="true">
    <PIcon :name="(icon as IconName)" :size="Math.round(size * 0.46)" />
  </span>
</template>

<style scoped>
.p-face {
  flex-shrink: 0;
  display: grid;
  place-items: center;
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg);
}

.p-face.is-working {
  box-shadow: inset 0 0 0 1px var(--line-strong), 0 0 0 0 var(--line-strong);
  animation: p-face-pulse 1.8s ease-out infinite;
}

@keyframes p-face-pulse {
  to {
    box-shadow: inset 0 0 0 1px var(--line-strong), 0 0 0 6px transparent;
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-face.is-working {
    animation: none;
  }
}
</style>
