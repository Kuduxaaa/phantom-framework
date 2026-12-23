<script setup lang="ts">
/**
 * Progress of each engine stage of a running scan: name, bar and
 * done/total.
 */

import type { StageProgress } from '@/utils/scanView'

interface Props {
  stages: StageProgress[]
}

defineProps<Props>()
</script>

<template>
  <ul class="p-scan-progress__stages">
    <li v-for="stage in stages" :key="stage.name">
      <span>{{ stage.name }}</span>
      <span class="p-scan-progress__stage-bar"><span :style="{ width: `${stage.total ? (stage.done / stage.total) * 100 : 0}%` }" /></span>
      <span class="p-scan-progress__stage-count">{{ stage.done }}/{{ stage.total }}</span>
    </li>
  </ul>
</template>

<style scoped>
.p-scan-progress__stages {
  display: grid;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-scan-progress__stages li {
  display: grid;
  grid-template-columns: 120px minmax(0, 1fr) 72px;
  align-items: center;
  gap: 12px;
  font-size: 12.5px;
  color: var(--fg-muted);
  text-transform: capitalize;
}

.p-scan-progress__stage-bar {
  height: 4px;
  border-radius: 999px;
  background: var(--surface-3);
  overflow: hidden;
}

.p-scan-progress__stage-bar span {
  display: block;
  height: 100%;
  background: var(--fg-muted);
  transition: width var(--dur-slow) var(--ease-out);
}

.p-scan-progress__stage-count {
  font-family: var(--font-mono);
  font-size: 12px;
  text-align: right;
  color: var(--fg-subtle);
}
</style>
