<script setup lang="ts">
/**
 * An agent's picture: its icon on a quiet tile.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'

interface Props {
  icon:  string
  size?: number
}

withDefaults(defineProps<Props>(), { size: 34 })
</script>

<template>
  <span class="p-face" :style="{ width: `${size}px`, height: `${size}px`, borderRadius: `${Math.round(size * 0.3)}px` }" aria-hidden="true">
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
</style>
