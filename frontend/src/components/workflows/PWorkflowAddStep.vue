<script setup lang="ts">
/**
 * The menu that adds a step: every kind of step with what it does. The
 * trigger is the default slot, so the same menu serves the button under
 * the list and the + between two steps.
 */

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { NodeSpec } from '@/api/workflowTypes'

defineProps<{ nodes: NodeSpec[] }>()

const emit = defineEmits<{ add: [kind: string] }>()
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child><slot /></DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-80">
      <DropdownMenuItem v-for="node in nodes" :key="node.kind" class="p-wfa__item" @select="emit('add', node.kind)">
        <strong>{{ node.title }}</strong>
        <span>{{ node.description }}</span>
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-wfa__item {
  flex-direction: column;
  align-items: flex-start;
  gap: 1px;
  padding: 7px 10px;
}

.p-wfa__item strong {
  font-size: var(--t-base);
  font-weight: 500;
}

.p-wfa__item span {
  font-size: var(--t-sm);
  line-height: 1.45;
  color: var(--fg-subtle);
}
</style>
