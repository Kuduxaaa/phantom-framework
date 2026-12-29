<script setup lang="ts">
/**
 * Read-only code view of the message viewer: numbered, foldable lines
 * with find matches marked. Short messages render every line; long ones
 * (over VIRTUAL_FROM visible lines) are virtualized so multi-megabyte
 * bodies stay smooth, with wrapped lines measured as they render.
 */

import { useVirtualizer } from '@tanstack/vue-virtual'
import { computed, nextTick, ref, watch } from 'vue'
import PCodeLine from './PCodeLine.vue'
import type { CodeLinesState } from '@/composables/useCodeLines'
import type { MessageFindState } from '@/composables/useMessageFind'
import type { FindMatch } from '@/utils/viewer/find'
import { gutterWidth } from '@/utils/viewer/lines'

interface Props {
  code:    CodeLinesState
  find?:   MessageFindState | null
  wrap:    boolean
  numbers: boolean
}

const props = withDefaults(defineProps<Props>(), {
  find: null,
})

const VIRTUAL_FROM = 400
const LINE_HEIGHT = 20

const scroller = ref<HTMLElement | null>(null)

const visible = computed<number[]>(() => props.code.visible.value)
const virtual = computed<boolean>(() => visible.value.length > VIRTUAL_FROM)
const gutter = computed<number>(() => gutterWidth(props.code.lines.value.length))
const foldable = computed<boolean>(() => props.code.folds.value.size > 0)
const noMatches: FindMatch[] = []

const virtualizer = useVirtualizer(
  computed(() => ({
    count:            virtual.value ? visible.value.length : 0,
    getScrollElement: () => scroller.value,
    estimateSize:     () => LINE_HEIGHT,
    overscan:         30,
  })),
)

const rows = computed(() => virtualizer.value.getVirtualItems())

function measure(element: unknown): void {
  if (element instanceof HTMLElement) {
    virtualizer.value.measureElement(element)
  }
}

function matchesOf(line: number): FindMatch[] {
  return props.find?.byLine.value.get(line) ?? noMatches
}

function foldEnd(line: number): number | null {
  return props.code.folds.value.get(line) ?? null
}

/**
 * Bring the current find match into view, unfolding what hides it.
 */
async function showMatch(match: FindMatch | null): Promise<void> {
  if (!match) {
    return
  }

  props.code.reveal(match.line)
  await nextTick()

  const position = visible.value.indexOf(match.line)

  if (virtual.value && position >= 0) {
    virtualizer.value.scrollToIndex(position, { align: 'center' })

    return
  }

  scroller.value?.querySelector(`[data-line="${match.line}"]`)?.scrollIntoView({ block: 'nearest' })
}

watch(() => props.find?.active.value ?? null, (match) => void showMatch(match))
</script>

<template>
  <div ref="scroller" class="p-message__code p-message__scroll" :class="{ 'is-wrapped': wrap }" role="region" aria-label="Message text">
    <div v-if="virtual" class="p-message__space" :style="{ height: `${virtualizer.getTotalSize()}px` }">
      <div
        v-for="row in rows"
        :key="visible[row.index]"
        :ref="measure"
        :data-index="row.index"
        class="p-message__row"
        :style="{ transform: `translateY(${row.start}px)` }"
      >
        <PCodeLine
          :line="code.lines.value[visible[row.index]!]!"
          :numbers="numbers"
          :gutter="gutter"
          :foldable="foldable"
          :fold-end="foldEnd(visible[row.index]!)"
          :folded="code.folded.value.has(visible[row.index]!)"
          :matches="matchesOf(visible[row.index]!)"
          :current="find?.active.value ?? null"
          @toggle="code.toggle"
        />
      </div>
    </div>

    <template v-else>
      <PCodeLine
        v-for="index in visible"
        :key="index"
        :line="code.lines.value[index]!"
        :numbers="numbers"
        :gutter="gutter"
        :foldable="foldable"
        :fold-end="foldEnd(index)"
        :folded="code.folded.value.has(index)"
        :matches="matchesOf(index)"
        :current="find?.active.value ?? null"
        @toggle="code.toggle"
      />
    </template>
  </div>
</template>

<style scoped>
.p-message__code {
  margin: 0;
  padding: 12px 14px 16px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
  color: var(--fg-muted);
  tab-size: 2;
  white-space: pre;
}

.p-message__code.is-wrapped {
  white-space: pre-wrap;
  word-break: break-all;
}

.p-message__scroll {
  flex: 1;
  min-height: 0;
  overflow: auto;
}

.p-message__space {
  position: relative;
  width: 100%;
}

.p-message__row {
  position: absolute;
  top: 0;
  left: 0;
  width: 100%;
}

@media (max-width: 1366px) {
  .p-message__code {
    padding: 10px 12px 12px;
  }
}
</style>
