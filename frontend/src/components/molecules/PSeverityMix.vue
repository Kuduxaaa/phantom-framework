<script setup lang="ts">
/**
 * How many findings of each severity, as coloured dots with counts.
 */

import { computed } from 'vue'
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
      <i :style="{ background: `var(--sev-${part.severity.toLowerCase()})` }" aria-hidden="true" />{{ part.count }}<span class="sr-only"> {{ part.severity.toLowerCase() }}</span>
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
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-mix i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
}
</style>
