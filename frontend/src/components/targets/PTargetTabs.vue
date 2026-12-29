<script lang="ts">
import type { Severity } from '@/types'

export interface TargetTab<V extends string> {
  id:     V
  label:  string
  count?: number
  warn?:  boolean
  mark?:  Severity
}
</script>

<script setup lang="ts" generic="T extends string">
/**
 * Section tabs of the target page: labels with optional counts and a
 * sliding underline that follows the active tab. `mark` puts a severity
 * before the count, `warn` colours the count for what needs attention.
 */

import { nextTick, onMounted, ref, watch } from 'vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'

interface Props {
  tabs: TargetTab<T>[]
}

const props = defineProps<Props>()

const active = defineModel<T>({ required: true })

const bar = ref<HTMLElement | null>(null)
const indicator = ref<{ left: number; width: number }>({ left: 0, width: 0 })

/**
 * Move the underline under the active tab.
 */
function place(): void {
  const button = bar.value?.querySelector<HTMLElement>('[aria-selected="true"]')

  if (button) {
    indicator.value = { left: button.offsetLeft, width: button.offsetWidth }
  }
}

watch([active, () => props.tabs.map((tab) => `${tab.label} ${tab.count ?? ''}`).join('|')], () => void nextTick(place))
onMounted(place)
</script>

<template>
  <div ref="bar" class="p-target-tabs" role="tablist">
    <button
      v-for="tab in tabs"
      :key="tab.id"
      type="button"
      role="tab"
      :aria-selected="active === tab.id"
      :class="{ 'is-active': active === tab.id }"
      @click="active = tab.id"
    >
      {{ tab.label }}
      <PSeverityMark v-if="tab.mark" :level="tab.mark" />
      <span v-if="tab.count !== undefined" class="p-target-tabs__count" :class="{ 'is-warn': tab.warn }">{{ tab.count }}</span>
    </button>

    <span class="p-target-tabs__line" :style="{ transform: `translateX(${indicator.left}px)`, width: `${indicator.width}px` }" />
  </div>
</template>

<style scoped>
.p-target-tabs {
  position: relative;
  display: flex;
  gap: 24px;
  box-shadow: inset 0 -1px 0 var(--line);
}

.p-target-tabs button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 40px;
  padding: 0;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease);
}

.p-target-tabs button:hover,
.p-target-tabs button.is-active {
  color: var(--fg);
}

.p-target-tabs__count {
  font-size: var(--t-base);
  font-weight: 400;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-target-tabs__count.is-warn {
  color: var(--warn);
}

.p-target-tabs__line {
  position: absolute;
  left: 0;
  bottom: 0;
  height: 2px;
  border-radius: 2px;
  background: var(--fg);
  transition:
    transform var(--dur-slow) var(--ease-out),
    width var(--dur-slow) var(--ease-out);
}
</style>
