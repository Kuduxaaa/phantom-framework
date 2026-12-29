<script setup lang="ts">
/**
 * Findings by severity as one bar in proportion, with the count of each
 * under it.
 */

import { computed } from 'vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import type { Finding } from '@/types'
import { severityMix } from '@/utils/findingGroups'

interface Props {
  findings: Pick<Finding, 'severity'>[]
}

const props = defineProps<Props>()

const mix = computed(() => severityMix(props.findings))
</script>

<template>
  <div class="p-sevbar">
    <div class="p-sevbar__track p-grow" aria-hidden="true">
      <i v-for="part in mix" :key="part.severity" :style="{ flexGrow: part.count, background: `var(--sev-${part.severity.toLowerCase()}-fill)` }" />
    </div>
    <ul v-if="mix.length">
      <li v-for="part in mix" :key="part.severity">
        <PSeverityMark :level="part.severity" />
        <span>{{ part.severity.charAt(0) + part.severity.slice(1).toLowerCase() }}</span>
        <b>{{ part.count }}</b>
      </li>
    </ul>
    <p v-else>No findings</p>
  </div>
</template>

<style scoped>
.p-sevbar {
  display: grid;
  gap: 12px;
}

.p-sevbar__track {
  display: flex;
  gap: 2px;
  height: 6px;
  overflow: hidden;
  border-radius: var(--r-full);
  background: var(--fill-2);
}

.p-sevbar__track i {
  flex: 0 1 0;
  min-width: 6px;
  transition: flex-grow var(--dur-slow) var(--ease-out);
}

.p-sevbar ul {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 24px;
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: var(--t-base);
}

.p-sevbar li {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--fg-muted);
}

.p-sevbar b {
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-sevbar p {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
