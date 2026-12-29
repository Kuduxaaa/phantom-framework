<script setup lang="ts">
/**
 * The workspace sheet: the raised, rounded surface every page draws its
 * main content on, set apart from the navigation by the same gap it
 * keeps from the window's other edges. It is the target of the shell's
 * "Skip to content" link (`#main`). In a narrow window it starts with
 * the top bar that opens the navigation drawer, and below `phone` it
 * fills the window edge to edge.
 */

import PTopBar from '@/components/shell/PTopBar.vue'
import { useViewport } from '@/composables/useViewport'

const { narrow } = useViewport()
</script>

<template>
  <main id="main" class="p-sheet" tabindex="-1">
    <PTopBar v-if="narrow" />
    <slot />
  </main>
</template>

<style scoped>
.p-sheet:focus {
  outline: none;
}

.p-sheet {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  margin: 10px;
  border-radius: var(--r-4);
  background: var(--surface);
  box-shadow:
    0 0 0 1px var(--edge);
  overflow: hidden;
  animation: p-sheet-in var(--dur-slow) var(--ease-out);
}

@media (max-width: 1366px) {
  .p-sheet {
    margin: 8px;
  }
}

@media (max-width: 639.98px) {
  .p-sheet {
    margin: 0;
    border-radius: 0;
    box-shadow: none;
  }
}

@keyframes p-sheet-in {
  from {
    opacity: 0;
    transform: translateY(4px);
  }

  to {
    opacity: 1;
    transform: none;
  }
}
</style>
