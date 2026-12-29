<script setup lang="ts">
/**
 * One side-by-side row of the Comparer diff.
 *
 * Draws the line numbers and both cells. Changed characters are marked,
 * credentials stay masked until revealed, and a very long value folds to
 * one line with a "show all" button.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { DiffRow } from '@/utils/diff'
import { diffCell, type DiffCell, type DiffSide } from '@/utils/comparer'

interface Props {
  row:       DiffRow
  index:     number
  cursor:    boolean
  reveal:    boolean
  openLines: Set<string>
}

const props = defineProps<Props>()

const emit = defineEmits<{ unfold: [side: DiffSide] }>()

const SIDES = ['left', 'right'] as const

const cells = computed<Record<DiffSide, DiffCell>>(() => {
  const options = { reveal: props.reveal, openLines: props.openLines }

  return {
    left:  diffCell(props.row, 'left', props.index, options),
    right: diffCell(props.row, 'right', props.index, options),
  }
})
</script>

<template>
  <div class="p-compare__row" :class="[`is-${row.kind}`, { 'is-cursor': cursor }]" :data-row="index" role="row">
    <template v-for="side in SIDES" :key="side">
      <span class="p-compare__no">{{ side === 'left' ? (row.leftNo ?? '') : (row.rightNo ?? '') }}</span>
      <span class="p-compare__cell" :class="`is-${side}`">
        <template v-for="(piece, k) in cells[side].parts" :key="k">
          <mark v-if="piece.changed && row.kind === 'changed'" class="p-compare__mark" :class="`is-${side}`">{{ piece.text }}</mark>
          <template v-else>{{ piece.text }}</template>
        </template>
        <button v-if="cells[side].folded" type="button" class="p-compare__more" @click="emit('unfold', side)">
          show all
        </button>
        <span v-if="cells[side].masked" class="p-compare__lock"><PIcon name="lock" :size="10" /></span>
      </span>
    </template>
  </div>
</template>

<style scoped>
.p-compare__row {
  display: grid;
  grid-template-columns: 48px minmax(0, 1fr) 48px minmax(0, 1fr);
}

.p-compare__no {
  padding-right: 10px;
  text-align: right;
  color: var(--fg-faint);
  user-select: none;
  font-variant-numeric: tabular-nums;
}

.p-compare__cell {
  padding: 0 12px 0 6px;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg-muted);
}

.p-compare__cell.is-left {
  border-right: 1px solid var(--line);
}

.is-removed .is-left {
  background: var(--diff-del);
  color: var(--fg);
}

.is-added .is-right {
  background: var(--diff-add);
  color: var(--fg);
}

.is-changed .p-compare__cell {
  background: var(--diff-mod);
  color: var(--fg);
}

.p-compare__mark {
  border-radius: var(--r-1);
  color: var(--fg);
}

.p-compare__mark.is-left {
  background: var(--diff-del-mark);
}

.p-compare__mark.is-right {
  background: var(--diff-add-mark);
}

.p-compare__more {
  margin-left: 6px;
  padding: 0 6px;
  border-radius: var(--r-1);
  background: var(--diff-same-mark);
  font-family: var(--font-sans);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
}

.p-compare__more:hover {
  color: var(--fg);
}

.p-compare__lock {
  margin-left: 6px;
  color: var(--fg-faint);
}

.p-compare__row.is-cursor .p-compare__no {
  color: var(--accent);
}
</style>
