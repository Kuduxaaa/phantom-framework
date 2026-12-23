<script setup lang="ts">
/**
 * The quiet ⋯ of a page header: a menu for the actions that are not the
 * page's main one. Items go in the default slot as `DropdownMenuItem`s.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'

interface Props {
  label?: string
}

withDefaults(defineProps<Props>(), {
  label: 'More actions',
})

const emit = defineEmits<{ open: [] }>()
</script>

<template>
  <DropdownMenu @update:open="(open: boolean) => open && emit('open')">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-more-menu" :aria-label="label" :title="label">
        <PIcon name="more" :size="16" />
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" :side-offset="6" class="w-60">
      <slot />
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-more-menu {
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-more-menu:hover,
.p-more-menu[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-more-menu:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
</style>
