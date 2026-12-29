<script setup lang="ts">
/**
 * One total as a bar of its parts, each named with its count under it.
 * The parts are steps of one ink, and only what went wrong has a colour.
 */

import { computed } from 'vue'
import type { CoverageSplit } from '@/utils/scanCoverage'

interface Props {
  split: CoverageSplit
}

const props = defineProps<Props>()

const total = computed<number>(() => props.split.parts.reduce((sum, part) => sum + part.count, 0))

function share(count: number): string {
  const percent = (count / total.value) * 100

  return percent > 0 && percent < 1 ? '<1%' : `${Math.round(percent)}%`
}
</script>

<template>
  <section class="p-split">
    <h2>{{ split.title }} <span>{{ total.toLocaleString() }}</span></h2>
    <div class="p-split__bar" aria-hidden="true">
      <i v-for="part in split.parts" :key="part.key" :class="`is-${part.tone}`" :style="{ flexGrow: part.count }" :title="`${part.label}: ${part.count.toLocaleString()} (${share(part.count)})`" />
    </div>
    <dl>
      <div v-for="part in split.parts" :key="part.key">
        <dt><i :class="`is-${part.tone}`" aria-hidden="true" />{{ part.label }}</dt>
        <dd>{{ part.count.toLocaleString() }}<small>{{ share(part.count) }}</small></dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.p-split h2 {
  display: flex;
  justify-content: space-between;
  margin: 0 0 14px;
  font-size: var(--t-md);
  font-weight: 500;
  line-height: 26px;
}

.p-split h2 span {
  font-weight: 400;
  font-variant-numeric: tabular-nums;
  color: var(--fg-subtle);
}

.p-split__bar {
  display: flex;
  gap: 2px;
  height: 10px;
  margin-bottom: 14px;
}

.p-split__bar i {
  flex-basis: 4px;
  border-radius: var(--r-1);
  transition: opacity var(--dur) var(--ease);
}

.p-split__bar:hover i:not(:hover) {
  opacity: 0.4;
}

.p-split i.is-strong {
  background: color-mix(in srgb, var(--fg) 88%, transparent);
}

.p-split i.is-middle {
  background: color-mix(in srgb, var(--fg) 54%, transparent);
}

.p-split i.is-soft {
  background: color-mix(in srgb, var(--fg) 30%, transparent);
}

.p-split i.is-wrong {
  background: var(--err);
}

.p-split dl {
  display: grid;
  margin: 0;
}

.p-split dl > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 16px;
  padding: 5px 0;
  font-size: var(--t-base);
}

.p-split dt {
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--fg-subtle);
}

.p-split dt i {
  width: 8px;
  height: 8px;
  flex-shrink: 0;
  border-radius: var(--r-1);
}

.p-split dd {
  margin: 0;
  font-variant-numeric: tabular-nums;
}

.p-split small {
  display: inline-block;
  width: 44px;
  font-size: var(--t-base);
  text-align: right;
  color: var(--fg-faint);
}
</style>
