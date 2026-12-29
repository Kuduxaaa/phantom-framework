<script setup lang="ts">
/**
 * Virtualized list of a session's messages. Loads the next page when the
 * reader nears the end, and follows new messages only while the reader is
 * already at the bottom.
 */

import { computed, nextTick, ref, watch } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import PWsFrameRow from './PWsFrameRow.vue'
import type { WsFramesState } from '@/composables/useWsFrames'

interface Props {
  state: WsFramesState
}

const props = defineProps<Props>()

const ROW_HEIGHT = 34

const scroller = ref<HTMLElement | null>(null)
const stuck = ref<boolean>(true)

const virtualizer = useVirtualizer(
  computed(() => ({
    count:            props.state.frames.value.length,
    getScrollElement: () => scroller.value,
    estimateSize:     () => ROW_HEIGHT,
    overscan:         20,
  })),
)

const rows = computed(() => virtualizer.value.getVirtualItems())

function onScroll(): void {
  const element = scroller.value

  if (!element) {
    return
  }

  stuck.value = element.scrollHeight - element.scrollTop - element.clientHeight < ROW_HEIGHT * 2

  if (element.scrollHeight - element.scrollTop - element.clientHeight < ROW_HEIGHT * 20) {
    void props.state.loadMore()
  }
}

watch(() => props.state.frames.value.length, (count, before) => {
  if (stuck.value && props.state.open.value && count > (before ?? 0)) {
    void nextTick(() => virtualizer.value.scrollToIndex(count - 1, { align: 'end' }))
  }
})

watch(rows, (visible) => {
  const last = visible[visible.length - 1]

  if (last && last.index >= props.state.frames.value.length - 20) {
    void props.state.loadMore()
  }
})
</script>

<template>
  <div ref="scroller" class="p-wslist" @scroll.passive="onScroll">
    <div v-if="state.loading.value && !state.frames.value.length" class="p-wslist__loading" role="status" aria-busy="true" aria-label="Loading">
      <span v-for="index in 6" :key="index" class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="!state.frames.value.length" class="p-wslist__empty">
      {{ state.filters.value.direction !== 'all' || state.filters.value.opcodes.size || state.filters.value.search ? 'No messages match these filters.' : state.open.value ? 'Waiting for the first message…' : 'No messages were recorded.' }}
    </p>

    <div v-else class="p-wslist__space" :style="{ height: `${virtualizer.getTotalSize()}px` }">
      <div
        v-for="row in rows"
        :key="state.frames.value[row.index]!.seq"
        class="p-wslist__row"
        :style="{ transform: `translateY(${row.start}px)` }"
      >
        <PWsFrameRow
          :frame="state.frames.value[row.index]!"
          :opened-at="state.summary.value?.opened_at ?? null"
          :active="state.selectedSeq.value === state.frames.value[row.index]!.seq"
          @click="state.select(state.frames.value[row.index]!)"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.p-wslist {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 4px 6px;
}

.p-wslist__space {
  position: relative;
}

.p-wslist__row {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 34px;
}

.p-wslist__loading {
  display: grid;
  gap: 8px;
  padding: 8px;
}

.p-wslist__loading span {
  height: 22px;
  border-radius: var(--r-2);
}

.p-wslist__empty {
  margin: 0;
  padding: 24px 16px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
