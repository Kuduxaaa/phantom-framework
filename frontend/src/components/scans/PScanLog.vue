<script setup lang="ts">
/**
 * The scan's log: a level filter, line count, and the lines themselves.
 * The view follows new lines only while the reader is at the bottom, and
 * shows a live cursor while the scan runs.
 */

import { computed, nextTick, ref, watch } from 'vue'
import PScanLine from '@/components/molecules/PScanLine.vue'
import type { ScanLogLine } from '@/api/types'

type StreamFilter = 'all' | 'finding' | 'info' | 'warn' | 'error'

interface Props {
  lines:  ScanLogLine[]
  live:   boolean
  scanId: number
}

const props = defineProps<Props>()

const FILTERS: { value: StreamFilter; label: string }[] = [
  { value: 'all',     label: 'All' },
  { value: 'finding', label: 'Findings' },
  { value: 'info',    label: 'Info' },
  { value: 'warn',    label: 'Warnings' },
  { value: 'error',   label: 'Errors' },
]

const filter = ref<StreamFilter>('all')
const container = ref<HTMLDivElement | null>(null)
const stuck = ref<boolean>(true)

/**
 * Only the levels that have lines are offered.
 */
const offered = computed(() => FILTERS.filter((item) => item.value === 'all' || item.value === filter.value || count(item.value) > 0))

const shown = computed<ScanLogLine[]>(() => (filter.value === 'all' ? props.lines : props.lines.filter((line) => line.level === filter.value)))

function count(value: StreamFilter): number {
  return value === 'all' ? props.lines.length : props.lines.filter((line) => line.level === value).length
}

function onScroll(): void {
  const element = container.value

  if (element) {
    stuck.value = element.scrollHeight - element.scrollTop - element.clientHeight < 24
  }
}

function toBottom(): void {
  void nextTick(() => {
    if (container.value) {
      container.value.scrollTop = container.value.scrollHeight
    }
  })
}

watch(() => shown.value.length, () => {
  if (stuck.value) {
    toBottom()
  }
})

watch(() => props.scanId, () => {
  stuck.value = true
  filter.value = 'all'
  toBottom()
}, { immediate: true })
</script>

<template>
  <section class="p-scan-log">
    <header>
      <div class="p-scan-log__filters" role="tablist" aria-label="Log level">
        <button
          v-for="item in offered"
          :key="item.value"
          type="button"
          role="tab"
          :aria-selected="filter === item.value"
          :class="{ 'is-on': filter === item.value }"
          @click="filter = item.value"
        >
          {{ item.label }}
          <span>{{ count(item.value) }}</span>
        </button>
      </div>
    </header>

    <div ref="container" class="p-scan-log__lines" @scroll="onScroll">
      <PScanLine v-for="(line, index) in shown" :key="`${line.ts}-${index}`" :line="line" />
      <p v-if="!shown.length && !live" class="p-scan-log__empty">No lines{{ filter === 'all' ? '' : ' at this level' }}.</p>
      <div v-if="live && filter === 'all'" class="p-scan-log__cursor"><span /></div>
    </div>
  </section>
</template>

<style scoped>
.p-scan-log {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.p-scan-log header {
  display: flex;
  align-items: center;
  padding: 0 0 8px;
}

.p-scan-log__filters {
  display: flex;
  gap: 2px;
}

.p-scan-log__filters button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-scan-log__filters button:hover {
  color: var(--fg);
}

.p-scan-log__filters button.is-on {
  color: var(--fg);
  background: var(--active);
}

.p-scan-log__filters span {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-scan-log__lines {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 8px 0 16px;
}

.p-scan-log__empty {
  margin: 0;
  padding: 24px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-scan-log__cursor {
  padding: 4px 16px;
}

.p-scan-log__cursor span {
  display: inline-block;
  width: 7px;
  height: 14px;
  background: var(--fg-muted);
  animation: p-scan-blink 1s steps(2) infinite;
}

@keyframes p-scan-blink {
  50% {
    opacity: 0;
  }
}
</style>
