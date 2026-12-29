<script setup lang="ts">
/**
 * Floating list of reference suggestions under the writer. Mouse down
 * chooses (before the textarea loses focus); the highlighted row follows
 * the keyboard.
 */

import type { LinkSuggestion } from '@/composables/useLinkSuggestions'
import { kindLabel } from '@/utils/notes/objects'
import { maskText } from '@/utils/secrets'

interface Props {
  items:       LinkSuggestion[]
  loading:     boolean
  highlighted: number
}

defineProps<Props>()

const emit = defineEmits<{
  choose: [item: LinkSuggestion]
  hover:  [index: number]
}>()
</script>

<template>
  <div class="p-suggest" role="listbox" aria-label="Link to">
    <p v-if="loading && !items.length" class="p-suggest__state">Searching…</p>
    <p v-else-if="!items.length" class="p-suggest__state">Nothing matches</p>

    <button
      v-for="(item, index) in items"
      :key="item.key"
      type="button"
      role="option"
      :aria-selected="index === highlighted"
      class="p-suggest__row"
      :class="{ 'is-on': index === highlighted }"
      @mousedown.prevent="emit('choose', item)"
      @mousemove="emit('hover', index)"
    >
      <span v-if="item.kind && item.id !== null" class="p-suggest__kind">{{ kindLabel(item.kind) }}</span>
      <span class="p-suggest__label">{{ maskText(item.label) }}</span>
      <span class="p-suggest__sub">{{ item.sub }}</span>
    </button>
  </div>
</template>

<style scoped>
.p-suggest {
  position: absolute;
  z-index: 20;
  left: 0;
  top: 100%;
  width: min(460px, 100%);
  max-height: 320px;
  overflow: auto;
  margin-top: 6px;
  padding: 4px;
  border-radius: var(--r-3);
  background: var(--floating);
  box-shadow: var(--shadow-floating), inset 0 0 0 1px var(--line);
  animation: p-suggest-in var(--dur) var(--ease-out);
}

.p-suggest__state {
  margin: 0;
  padding: 10px 12px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-suggest__row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  text-align: left;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-suggest__row.is-on {
  background: var(--hover);
  color: var(--fg);
}

.p-suggest__kind {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--accent-hover);
}

.p-suggest__label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-suggest__sub {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

@keyframes p-suggest-in {
  from {
    opacity: 0;
    transform: translateY(-3px);
  }
}
</style>
