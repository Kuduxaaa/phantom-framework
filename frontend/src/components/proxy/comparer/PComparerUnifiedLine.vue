<script setup lang="ts">
/**
 * One line of the unified Comparer view: both line numbers, the `-`, `+`
 * or blank gutter, and the text with its changed characters marked.
 * Credentials stay masked until revealed and a very long value folds to
 * one line, exactly as in the side-by-side view.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { diffCell, type DiffCell, type DiffSide } from '@/utils/comparer'
import type { UnifiedLine } from '@/utils/comparerUnified'

interface Props {
  line:      UnifiedLine
  cursor:    boolean
  reveal:    boolean
  openLines: Set<string>
}

const props = defineProps<Props>()

const emit = defineEmits<{ unfold: [side: DiffSide] }>()

const cell = computed<DiffCell>(() => diffCell(props.line.row, props.line.side, props.line.index, { reveal: props.reveal, openLines: props.openLines }))

const tone = computed<string>(() => (props.line.sign === '-' ? 'is-minus' : props.line.sign === '+' ? 'is-plus' : 'is-same'))
</script>

<template>
  <div class="p-uni" :class="[tone, { 'is-cursor': cursor }]" :data-row="line.first ? line.index : undefined" role="row">
    <span class="p-uni__no">{{ line.sign === '+' ? '' : (line.row.leftNo ?? '') }}</span>
    <span class="p-uni__no">{{ line.sign === '-' ? '' : (line.row.rightNo ?? '') }}</span>
    <span class="p-uni__sign" aria-hidden="true">{{ line.sign }}</span>
    <span class="p-uni__text">
      <template v-for="(piece, k) in cell.parts" :key="k">
        <mark v-if="piece.changed && line.row.kind === 'changed'" class="p-uni__mark">{{ piece.text }}</mark>
        <template v-else>{{ piece.text }}</template>
      </template>
      <button v-if="cell.folded" type="button" class="p-uni__more" @click="emit('unfold', line.side)">show all</button>
      <span v-if="cell.masked" class="p-uni__lock"><PIcon name="lock" :size="10" /></span>
    </span>
  </div>
</template>

<style scoped>
.p-uni {
  display: grid;
  grid-template-columns: 44px 44px 20px minmax(0, 1fr);
}

.p-uni__no {
  padding-right: 8px;
  text-align: right;
  color: var(--fg-faint);
  user-select: none;
  font-variant-numeric: tabular-nums;
}

.p-uni__sign {
  text-align: center;
  color: var(--fg-faint);
  user-select: none;
}

.p-uni__text {
  padding: 0 12px 0 4px;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg-muted);
}

.p-uni.is-minus {
  background: var(--diff-del);
}

.p-uni.is-plus {
  background: var(--diff-add);
}

.p-uni.is-minus .p-uni__sign {
  color: var(--err);
}

.p-uni.is-plus .p-uni__sign {
  color: var(--ok);
}

.p-uni.is-minus .p-uni__text,
.p-uni.is-plus .p-uni__text {
  color: var(--fg);
}

.p-uni__mark {
  border-radius: var(--r-1);
  color: var(--fg);
}

.is-minus .p-uni__mark {
  background: var(--diff-del-mark);
}

.is-plus .p-uni__mark {
  background: var(--diff-add-mark);
}

.p-uni__more {
  margin-left: 6px;
  padding: 0 6px;
  border-radius: var(--r-1);
  background: var(--diff-same-mark);
  font-family: var(--font-sans);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
}

.p-uni__more:hover {
  color: var(--fg);
}

.p-uni__lock {
  margin-left: 6px;
  color: var(--fg-faint);
}

.p-uni.is-cursor .p-uni__no {
  color: var(--accent);
}
</style>
