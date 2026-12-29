<script setup lang="ts">
/**
 * The way back from one object to the list it is in.
 */

import PIcon from './PIcon.vue'

interface Props {
  to:    string
  label: string
}

defineProps<Props>()
</script>

<template>
  <RouterLink :to="to" class="p-back"><PIcon name="chevron-left" :size="13" />{{ label }}</RouterLink>
</template>

<style scoped>
.p-back {
  display: inline-flex;
  align-items: center;
  align-self: flex-start;
  gap: 5px;
  margin-left: -4px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
  text-decoration: none;
  transition: color var(--dur-fast) var(--ease);
}

.p-back:hover {
  color: var(--fg);
}
</style>
