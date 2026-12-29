<script setup lang="ts">
/**
 * One group of command palette results: its label and rows. The parent
 * owns the highlight; hovering a row asks to move it, clicking runs it.
 */

import PIcon from '../atoms/PIcon.vue'
import PKbd from '../atoms/PKbd.vue'
import { groupLabel, type Command } from '@/composables/usePaletteCommands'

interface Props {
  group:     string
  items:     Command[]
  activeId?: string
}

defineProps<Props>()

const emit = defineEmits<{
  hover: [cmd: Command]
  run:   [cmd: Command]
}>()
</script>

<template>
  <div class="p-palette__group" role="group" :aria-label="groupLabel(group)">
    <div class="label p-palette__group-label" aria-hidden="true">{{ groupLabel(group) }}</div>
    <button
      v-for="cmd in items"
      :id="`palette-option-${cmd.id}`"
      :key="cmd.id"
      type="button"
      class="p-palette__row"
      :class="{ 'is-active': activeId === cmd.id }"
      role="option"
      :aria-selected="activeId === cmd.id"
      tabindex="-1"
      @mousemove="emit('hover', cmd)"
      @click="emit('run', cmd)"
    >
      <PIcon :name="cmd.icon" :size="14" class="p-palette__row-icon" />
      <span class="p-palette__row-label">{{ cmd.label }}</span>
      <span v-if="cmd.sub" class="p-palette__row-sub">{{ cmd.sub }}</span>
      <span v-if="cmd.kbd" class="p-palette__row-kbds">
        <PKbd v-for="(k, i) in cmd.kbd.split(' ')" :key="i">{{ k }}</PKbd>
      </span>
    </button>
  </div>
</template>

<style scoped>
.p-palette__group {
  padding: 6px 0;
}

.p-palette__group-label {
  padding: 4px 16px;
}

.p-palette__row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 8px 16px;
  color: var(--fg);
  text-align: left;
  background: transparent;
}

.p-palette__row:hover,
.p-palette__row.is-active {
  background: var(--hover);
}

.p-palette__row-icon {
  color: var(--fg-muted);
}

.p-palette__row-label {
  flex: 1;
  font-size: var(--t-base);
}

.p-palette__row-sub {
  font-size: var(--t-xs);
  color: var(--fg-subtle);
}

.p-palette__row-kbds {
  display: inline-flex;
  gap: 3px;
}
</style>
