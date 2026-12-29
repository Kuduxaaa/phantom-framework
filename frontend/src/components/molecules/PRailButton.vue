<script setup lang="ts">
/**
 * One square button of the navigation rail, with a tooltip that names it
 * and shows its keyboard shortcut.
 *
 * The active button carries the shared highlight; it is a single element
 * with a common `layoutId`, so moving between pages slides it from the
 * old button to the new one instead of blinking.
 */

import { motion } from 'motion-v'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

interface Props {
  label:     string
  shortcut?: string
  active?:   boolean
}

defineProps<Props>()

defineEmits<{
  click: [event: MouseEvent]
}>()
</script>

<template>
  <Tooltip>
    <TooltipTrigger as-child>
      <button
        type="button"
        class="p-rail-button"
        :class="{ 'is-active': active }"
        :aria-label="label"
        :aria-current="active ? 'page' : undefined"
        @click="$emit('click', $event)"
      >
        <motion.span
          v-if="active"
          layout-id="rail-active"
          class="p-rail-button__highlight"
          :transition="{ type: 'spring', stiffness: 520, damping: 40 }"
        />

        <span class="p-rail-button__icon">
          <slot />
        </span>
      </button>
    </TooltipTrigger>

    <TooltipContent side="right" :side-offset="10">
      {{ label }}

      <kbd v-if="shortcut" class="p-rail-button__kbd">{{ shortcut }}</kbd>
    </TooltipContent>
  </Tooltip>
</template>

<style scoped>
.p-rail-button {
  position: relative;
  width: 38px;
  height: 38px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-3);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease),
    transform var(--dur-fast) var(--ease-out);
}

.p-rail-button:hover {
  color: var(--fg-muted);
  background: var(--hover);
}

.p-rail-button:active {
  transform: scale(0.95);
}

.p-rail-button.is-active {
  color: var(--fg);
  background: transparent;
}

.p-rail-button__highlight {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  background: var(--active);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-rail-button__icon {
  position: relative;
  display: inline-flex;
}

.p-rail-button__kbd {
  font-family: var(--font-sans);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  padding: 1px 5px;
  border-radius: var(--r-1);
  background: var(--fill-2);
}
</style>
