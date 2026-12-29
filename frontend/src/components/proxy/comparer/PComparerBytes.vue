<script setup lang="ts">
/**
 * Bytes view of the Comparer: A and B side by side, each with its own
 * offset, 16 hex bytes and their ASCII per row. The sides are aligned, so
 * an inserted byte shows as a gap on the other side and only that byte
 * is highlighted (`utils/byteAlign`); messages too different to align
 * quickly are compared position by position, and the view says so.
 *
 * The list is virtualized, so only the rows in view are built, whatever
 * the message size (up to the compared limit). Credential bytes show as
 * `••` until revealed. `scrollToRow` centres a row.
 */

import { computed, ref } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { BYTE_LIMIT, alignment, byteRow, byteRowCount, hexOffset, type ByteRow, type MessageBytes } from '@/utils/comparerBytes'

interface Props {
  a:      MessageBytes
  b:      MessageBytes
  cursor: number
  reveal: boolean
}

const props = defineProps<Props>()

const ROW_HEIGHT = 20

const SIDES = ['left', 'right'] as const

const scroller = ref<HTMLElement | null>(null)

const virtualizer = useVirtualizer(
  computed(() => ({
    count:            byteRowCount(props.a, props.b),
    getScrollElement: () => scroller.value,
    estimateSize:     () => ROW_HEIGHT,
    overscan:         24,
  })),
)

const rows = computed<{ key: number; start: number; row: ByteRow }[]>(() =>
  virtualizer.value.getVirtualItems().map((item) => ({ key: item.index, start: item.start, row: byteRow(props.a, props.b, item.index, props.reveal) })),
)

const truncated = computed<boolean>(() => props.a.truncated || props.b.truncated)

const positional = computed<boolean>(() => !alignment(props.a, props.b).aligned)

function scrollToRow(index: number): void {
  virtualizer.value.scrollToIndex(index, { align: 'center' })
}

defineExpose({ scrollToRow })
</script>

<template>
  <div ref="scroller" class="p-bytes" role="table" aria-label="Byte diff">
    <p v-if="truncated" class="p-bytes__note">Only the first {{ BYTE_LIMIT / 1024 / 1024 }} MiB of each message are compared.</p>
    <p v-if="positional" class="p-bytes__note">These messages differ too much to align; bytes are compared position by position.</p>

    <div class="p-bytes__head" role="row">
      <span>Offset</span>
      <span>A · {{ a.bytes.length.toLocaleString() }} bytes</span>
      <span>Offset</span>
      <span>B · {{ b.bytes.length.toLocaleString() }} bytes</span>
    </div>

    <div class="p-bytes__body" :style="{ height: `${virtualizer.getTotalSize()}px` }">
      <div
        v-for="item in rows"
        :key="item.key"
        class="p-bytes__row"
        :class="{ 'is-diff': item.row.differs, 'is-cursor': item.key === cursor }"
        :style="{ transform: `translateY(${item.start}px)` }"
        role="row"
      >
        <template v-for="side in SIDES" :key="side">
        <span class="p-bytes__offset">{{ hexOffset(side === 'left' ? item.row.offset : item.row.offsetB) }}</span>

        <span class="p-bytes__side">
          <span class="p-bytes__hex">
            <span
              v-for="(cell, k) in item.row[side]"
              :key="k"
              class="p-bytes__cell"
              :class="{ 'is-diff': cell.differs && cell.present, 'is-hole': cell.differs && !cell.present, 'is-masked': cell.masked, 'is-gap': k === 7 }"
            >{{ cell.present ? cell.hex : cell.differs ? '--' : '  ' }}</span>
          </span>
          <span class="p-bytes__ascii">
            <span v-for="(cell, k) in item.row[side]" :key="k" :class="{ 'is-diff': cell.differs && cell.present, 'is-hole': cell.differs && !cell.present, 'is-masked': cell.masked }">{{ cell.present ? cell.ascii : cell.differs ? '-' : ' ' }}</span>
          </span>
        </span>
        </template>
      </div>
    </div>
  </div>
</template>

<style scoped>
.p-bytes {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 0 0 16px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 20px;
}

.p-bytes__note {
  margin: 8px 16px;
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  color: var(--warn);
}

.p-bytes__head,
.p-bytes__row {
  display: grid;
  grid-template-columns: repeat(2, 72px max-content);
  column-gap: 20px;
  padding: 0 16px;
  min-width: max-content;
}

.p-bytes__head {
  position: sticky;
  top: 0;
  z-index: 1;
  padding-top: 8px;
  padding-bottom: 6px;
  background: var(--bg);
  border-bottom: 1px solid var(--line);
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-bytes__body {
  position: relative;
  margin-top: 6px;
}

.p-bytes__row {
  position: absolute;
  top: 0;
  left: 0;
  height: 20px;
}

.p-bytes__row.is-diff .p-bytes__offset {
  color: var(--warn);
}

.p-bytes__row.is-cursor .p-bytes__offset {
  color: var(--accent);
}

.p-bytes__offset {
  color: var(--fg-faint);
  user-select: none;
}

.p-bytes__side {
  display: flex;
  gap: 14px;
}

.p-bytes__hex {
  display: flex;
  gap: 5px;
  color: var(--fg-muted);
}

.p-bytes__cell {
  width: 2ch;
  white-space: pre;
}

.p-bytes__cell.is-gap {
  margin-right: 6px;
}

.p-bytes__ascii {
  display: flex;
  white-space: pre;
  color: var(--fg-subtle);
}

.p-bytes__ascii > span {
  width: 1ch;
}

.p-bytes__row.is-diff {
  background: var(--hover);
}

.p-bytes__hex .is-diff,
.p-bytes__ascii .is-diff {
  border-radius: 2px;
  background: var(--warn-bg);
  color: var(--warn);
}

.p-bytes .is-masked {
  color: var(--fg-faint);
}

.p-bytes .is-hole {
  color: var(--fg-faint);
}
</style>
