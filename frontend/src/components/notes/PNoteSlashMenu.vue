<script setup lang="ts">
/**
 * The `/` menu: block commands filtered by what follows the slash. The
 * highlighted row follows the keyboard; mouse down runs a command before
 * the editor loses focus.
 */

import type { SlashCommand } from '@/utils/notes/live/commands'

interface Props {
  commands:    SlashCommand[]
  highlighted: number
}

defineProps<Props>()

const emit = defineEmits<{
  choose: [command: SlashCommand]
  hover:  [index: number]
}>()
</script>

<template>
  <div class="p-slash" role="listbox" aria-label="Insert block">
    <p v-if="!commands.length" class="p-slash__empty">No block matches</p>

    <button
      v-for="(command, index) in commands"
      :key="command.id"
      type="button"
      role="option"
      :aria-selected="index === highlighted"
      class="p-slash__row"
      :class="{ 'is-on': index === highlighted }"
      @mousedown.prevent="emit('choose', command)"
      @mousemove="emit('hover', index)"
    >
      <span class="p-slash__label">{{ command.label }}</span>
      <span class="p-slash__hint">{{ command.hint }}</span>
    </button>
  </div>
</template>

<style scoped>
.p-slash {
  position: absolute;
  z-index: 20;
  width: 300px;
  max-height: 320px;
  overflow: auto;
  padding: 4px;
  border-radius: var(--r-3);
  background: var(--floating);
  box-shadow: var(--shadow-floating), inset 0 0 0 1px var(--line);
  animation: p-slash-in var(--dur) var(--ease-out);
}

.p-slash__row {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 1px;
  width: 100%;
  padding: 7px 10px;
  border-radius: var(--r-2);
  text-align: left;
}

.p-slash__row.is-on {
  background: var(--hover);
}

.p-slash__label {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-slash__hint {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-slash__empty {
  margin: 0;
  padding: 10px 12px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

@keyframes p-slash-in {
  from {
    opacity: 0;
    transform: translateY(-4px);
  }
}

@media (max-width: 639.98px) {
  .p-slash {
    width: min(300px, calc(100vw - 24px));
  }
}
</style>
