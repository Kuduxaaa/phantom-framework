<script setup lang="ts">
/**
 * Scrolling body of the Comparer: notes, diff rows and folded gaps.
 *
 * Both sides live in this one scroll container, so they always move
 * together. A gap row opens the unchanged lines it hides. `scrollToRow`
 * brings a row into the middle of the view.
 */

import { ref } from 'vue'
import PComparerLine from './PComparerLine.vue'
import type { DiffDisplay, DiffSide } from '@/utils/comparer'

interface Props {
  display:       DiffDisplay[]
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

/**
 * Smoothly scroll the row with this diff index to the middle of the view.
 */
function scrollToRow(index: number): void {
  root.value?.querySelector(`[data-row="${index}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' })
}

defineExpose({ scrollToRow })
</script>

<template>
  <div ref="root" class="p-compare__rows" role="table" aria-label="Line diff">
    <p v-if="truncated" class="p-compare__note">Only the first 4000 lines of each message are compared.</p>
    <p v-if="hiddenHeaders" class="p-compare__note is-quiet">{{ hiddenHeaders }} ignored {{ hiddenHeaders === 1 ? 'header is' : 'headers are' }} left out.</p>

    <template v-for="item in display" :key="item.type === 'row' ? `r${item.index}` : `g${item.start}`">
      <button v-if="item.type === 'gap'" type="button" class="p-compare__gap" @click="emit('openGap', item.start)">
        ⋯ {{ item.count }} unchanged {{ item.count === 1 ? 'line' : 'lines' }}
      </button>

      <PComparerLine
        v-else
        :row="item.row"
        :index="item.index"
        :cursor="item.index === cursor"
        :reveal="reveal"
        :open-lines="openLines"
        @unfold="(side) => emit('unfold', item.index, side)"
      />
    </template>
  </div>
</template>

<style scoped>
.p-compare__rows {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 8px 0 16px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
}

.p-compare__note {
  margin: 0 16px 8px;
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  color: var(--warn);
}

.p-compare__note.is-quiet {
  color: var(--fg-faint);
}

.p-compare__gap {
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

.p-compare__gap:hover {
  color: var(--fg);
  background: var(--surface-3);
}
</style>
