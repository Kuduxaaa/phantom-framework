<script setup lang="ts">
/**
 * Resizable list of held items, oldest first, with a ticking clock for
 * the time each one has left. Clicking an item selects it for editing.
 */

import { onBeforeUnmount, onMounted, ref } from 'vue'
import PResizeHandle from '@/components/atoms/PResizeHandle.vue'
import PInterceptQueueItem from './PInterceptQueueItem.vue'
import { useResizable } from '@/composables/useResizable'
import { useInterceptStore } from '@/stores/intercept'

const intercept = useInterceptStore()

const queuePanel = useResizable('intercept-queue', { initial: 340, min: 260, max: 560 })

const now = ref<Date>(new Date())

let clock: number | undefined

onMounted(() => {
  clock = window.setInterval(() => (now.value = new Date()), 1000)
})

onBeforeUnmount(() => {
  window.clearInterval(clock)
})
</script>

<template>
  <aside
    class="p-intercept__queue"
    :class="{ 'is-dragging': queuePanel.dragging.value }"
    :style="{ width: `${queuePanel.width.value}px` }"
  >
    <div class="p-intercept__queue-head">
      Held <span>{{ intercept.held.length }}</span>
    </div>

    <TransitionGroup name="p-intercept__row" tag="div" class="p-intercept__rows">
      <PInterceptQueueItem
        v-for="item in intercept.held"
        :key="item.id"
        :item="item"
        :active="item.id === intercept.selectedId"
        :now="now"
        @click="intercept.select(item.id)"
      />
    </TransitionGroup>

    <PResizeHandle :panel="queuePanel" edge="end" label="Resize held queue" />
  </aside>
</template>

<style scoped>
.p-intercept__queue {
  position: relative;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
  border-right: 1px solid var(--line);
  transition: width 320ms var(--ease-out);
}

.p-intercept__queue.is-dragging {
  transition: none;
}

.p-intercept__queue-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  padding: 14px 16px 8px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-intercept__rows {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 0 8px 8px;
}

.p-intercept__row-enter-active {
  transition:
    opacity 220ms var(--ease-out),
    transform 280ms var(--ease-out);
}

.p-intercept__row-leave-active {
  transition:
    opacity 160ms var(--ease),
    transform 160ms var(--ease);
}

.p-intercept__row-enter-from {
  opacity: 0;
  transform: translateY(-6px);
}

.p-intercept__row-leave-to {
  opacity: 0;
  transform: translateX(-12px);
}

.p-intercept__row-move {
  transition: transform 240ms var(--ease-out);
}
</style>
