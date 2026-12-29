<script setup lang="ts">
/**
 * One line of the code view: the gutter (line number and fold chevron)
 * and the highlighted text, with find matches marked. A wrapped line
 * keeps its number at the top of the gutter, never broken across rows.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { TextPiece } from '@/utils/secrets'
import { highlightLine, type FindMatch } from '@/utils/viewer/find'
import type { CodeLine } from '@/utils/viewer/lines'

interface Props {
  line:     CodeLine
  numbers:  boolean
  gutter:   number
  foldable: boolean
  foldEnd:  number | null
  folded:   boolean
  matches:  FindMatch[]
  current:  FindMatch | null
}

const props = defineProps<Props>()

const emit = defineEmits<{ toggle: [line: number] }>()

const pieces = computed<TextPiece[]>(() => highlightLine(props.line.pieces, props.matches, props.current))
const hidden = computed<number>(() => (props.foldEnd !== null ? props.foldEnd - props.line.index : 0))
</script>

<template>
  <div class="p-code-line" :class="{ 'is-numbered': numbers }" :data-line="line.index">
    <span v-if="numbers || foldable" class="p-code-line__gutter" :style="{ width: `${(numbers ? gutter : 0) + (foldable ? 2.5 : 0)}ch` }" aria-hidden="true">
      <span v-if="numbers" class="p-code-line__number">{{ line.index + 1 }}</span>
      <span v-if="foldable && foldEnd === null" class="p-code-line__fold" />
      <button
        v-if="foldEnd !== null"
        type="button"
        class="p-code-line__fold"
        :class="{ 'is-folded': folded }"
        tabindex="-1"
        :title="folded ? 'Unfold' : 'Fold'"
        @click="emit('toggle', line.index)"
      >
        <PIcon name="chevron-down" :size="11" />
      </button>
    </span>

    <span class="p-code-line__text"><span
      v-for="(piece, index) in pieces"
      :key="index"
      :class="piece.cls"
    >{{ piece.text }}</span><button
      v-if="folded"
      type="button"
      class="p-code-line__more"
      :title="`Show ${hidden} folded lines`"
      @click="emit('toggle', line.index)"
    >… {{ hidden }} {{ hidden === 1 ? 'line' : 'lines' }}</button></span>
  </div>
</template>

<style scoped>
.p-code-line {
  display: flex;
  min-width: 0;
  min-height: 1.7em;
}

.p-code-line__gutter {
  flex-shrink: 0;
  display: inline-flex;
  align-items: flex-start;
  justify-content: flex-end;
  gap: 2px;
  padding-right: 10px;
  color: var(--fg-faint);
  user-select: none;
}

.p-code-line__number {
  white-space: nowrap;
  word-break: normal;
  font-variant-numeric: tabular-nums;
  opacity: 0.7;
}

.p-code-line__fold {
  width: 14px;
  height: 20px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--fg-faint);
  opacity: 0.55;
  transition:
    opacity var(--dur-fast) var(--ease),
    transform var(--dur-fast) var(--ease);
  position: relative;
}

.p-code-line__fold::after {
  content: '';
  position: absolute;
  inset: -2px -5px;
}

.p-code-line:hover .p-code-line__fold,
.p-code-line__fold.is-folded {
  opacity: 1;
}

.p-code-line__fold.is-folded {
  transform: rotate(-90deg);
  color: var(--fg);
}

.p-code-line__text {
  flex: 1;
  min-width: 0;
}

.p-code-line__more {
  margin-left: 6px;
  padding: 0 6px;
  border-radius: var(--r-1);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-code-line__more:hover {
  color: var(--fg);
}
</style>
