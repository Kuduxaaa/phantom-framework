<script setup lang="ts">
/**
 * Scrolling body of the unified Comparer view: one column with `-` lines
 * of A before the `+` lines of B in each change, hunk headers and folded
 * "N unchanged lines" gaps that open in place. `scrollToRow` brings the
 * first line of a diff row into the middle of the view.
 */

import { ref } from 'vue'
import PComparerUnifiedLine from './PComparerUnifiedLine.vue'
import type { DiffSide } from '@/utils/comparer'
import type { UnifiedItem } from '@/utils/comparerUnified'

interface Props {
  items:         UnifiedItem[]
  cursor:        number
  reveal:        boolean
  openLines:     Set<string>
  truncated:     boolean
  hiddenHeaders: number
}

defineProps<Props>()

const emit = defineEmits<{
  openGap: [start: number]
  unfold:  [index: number, side: DiffSide]
}>()

const root = ref<HTMLElement | null>(null)

function scrollToRow(index: number): void {
  root.value?.querySelector(`[data-row="${index}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' })
}

function key(item: UnifiedItem, position: number): string {
  if (item.type === 'gap') return `g${item.start}`
  if (item.type === 'hunk') return `h${position}`

  return `${item.index}${item.sign}`
}

defineExpose({ scrollToRow })
</script>

<template>
  <div ref="root" class="p-uni-list" role="table" aria-label="Unified diff">
    <p v-if="truncated" class="p-uni-list__note">Only the first 4000 lines of each message are compared.</p>
    <p v-if="hiddenHeaders" class="p-uni-list__note is-quiet">{{ hiddenHeaders }} ignored {{ hiddenHeaders === 1 ? 'header is' : 'headers are' }} left out.</p>

    <template v-for="(item, position) in items" :key="key(item, position)">
      <button v-if="item.type === 'gap'" type="button" class="p-uni-list__gap" @click="emit('openGap', item.start)">
        ⋯ {{ item.count }} unchanged {{ item.count === 1 ? 'line' : 'lines' }}
      </button>

      <div v-else-if="item.type === 'hunk'" class="p-uni-list__hunk">{{ item.label }}</div>

      <PComparerUnifiedLine
        v-else
        :line="item"
        :cursor="item.index === cursor"
        :reveal="reveal"
        :open-lines="openLines"
        @unfold="(side) => emit('unfold', item.index, side)"
      />
    </template>
  </div>
</template>

<style scoped>
.p-uni-list {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 8px 0 16px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
}

.p-uni-list__note {
  margin: 0 16px 8px;
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  color: var(--warn);
}

.p-uni-list__note.is-quiet {
  color: var(--fg-faint);
}

.p-uni-list__hunk {
  padding: 2px 0 2px 112px;
  background: var(--surface-2);
  color: var(--fg-faint);
  user-select: none;
}

.p-uni-list__gap {
  display: block;
  width: calc(100% - 24px);
  margin: 4px 12px;
  padding: 4px 0;
  border-radius: var(--r-2);
  background: var(--surface-2);
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  color: var(--fg-faint);
  text-align: center;
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-uni-list__gap:hover {
  color: var(--fg);
  background: var(--surface-3);
}
</style>
