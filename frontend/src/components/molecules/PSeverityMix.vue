<script setup lang="ts">
/**
 * How many findings of each severity, as signal bars with counts.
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
  <span class="p-mix">
    <span v-for="part in mix" :key="part.severity" :title="`${part.count} ${part.severity.toLowerCase()}`">
      <PSeverityMark :level="part.severity" />{{ part.count }}<span class="sr-only"> {{ part.severity.toLowerCase() }}</span>
    </span>
  </span>
</template>

<style scoped>
.p-mix {
  display: inline-flex;
  align-items: center;
  gap: 12px;
}

.p-mix > span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}
</style>
