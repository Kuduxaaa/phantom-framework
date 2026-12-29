<script setup lang="ts">
/**
 * Add the next step: suggestions for the current output first (one click
 * each, never applied on their own), then every step grouped in a menu.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useDecoderStore } from '@/stores/decoder'
import type { Suggestion } from '@/utils/decoder/detect'
import { OPERATION_GROUPS, OPERATIONS, operation } from '@/utils/decoder/operations'

interface Props {
  suggestions: Suggestion[]
  lastText:    string | null
}

const props = defineProps<Props>()

const store = useDecoderStore()

function apply(suggestion: Suggestion): void {
  if (suggestion.id === 'token') {
    store.inspect(props.lastText ?? '')
  } else {
    store.addStep(suggestion.id)
  }
}

function label(suggestion: Suggestion): string {
  return suggestion.id === 'token' ? 'Inspect token' : operation(suggestion.id).label
}
</script>

<template>
  <div class="p-dadd">
    <DropdownMenu>
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-dadd__button">
          <PIcon name="plus" :size="13" />
          Add step
        </button>
      </DropdownMenuTrigger>

      <DropdownMenuContent align="start" :side-offset="6" class="p-dadd__menu w-60">
        <template v-for="(group, index) in OPERATION_GROUPS" :key="group">
          <DropdownMenuSeparator v-if="index" class="bg-hair" />
          <DropdownMenuLabel class="p-dadd__group">{{ group }}</DropdownMenuLabel>
          <DropdownMenuItem v-for="item in OPERATIONS.filter((op) => op.group === group)" :key="item.id" @select="store.addStep(item.id)">
            {{ item.label }}
          </DropdownMenuItem>
        </template>
      </DropdownMenuContent>
    </DropdownMenu>

    <TransitionGroup name="p-dadd-chip" tag="div" class="p-dadd__suggestions">
      <button
        v-for="suggestion in suggestions"
        :key="suggestion.id"
        type="button"
        class="p-dadd__chip"
        :title="`Looks like ${suggestion.reason}`"
        @click="apply(suggestion)"
      >
        {{ label(suggestion) }}
        <span>{{ suggestion.reason }}</span>
      </button>
    </TransitionGroup>
  </div>
</template>

<style scoped>
.p-dadd {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.p-dadd__button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-dadd__button:hover {
  background: var(--hover);
}

.p-dadd__menu {
  max-height: min(420px, 70vh);
  overflow-y: auto;
}

.p-dadd__group {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-dadd__suggestions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}

.p-dadd__chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
  background: var(--accent-soft);
  transition: filter var(--dur-fast) var(--ease);
}

.p-dadd__chip:hover {
  filter: brightness(1.15);
}

.p-dadd__chip span {
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-dadd-chip-enter-active,
.p-dadd-chip-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-dadd-chip-enter-from,
.p-dadd-chip-leave-to {
  opacity: 0;
  transform: scale(0.94);
}
</style>
