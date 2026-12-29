<script setup lang="ts">
/**
 * How bad things stand, as ten steps in the colour of the worst open
 * severity with its name beside them (`utils/risk.ts`).
 */

import { computed } from 'vue'
import type { Finding } from '@/types'
import { RISK_STEPS, riskOf } from '@/utils/risk'

interface Props {
  findings: Pick<Finding, 'severity' | 'status'>[]
}

const props = defineProps<Props>()

const risk = computed(() => riskOf(props.findings))
</script>

<template>
  <span class="p-risk" :title="risk.title" :style="{ '--risk': risk.level ? `var(--sev-${risk.level.toLowerCase()})` : 'var(--fg-faint)', '--risk-fill': risk.level ? `var(--sev-${risk.level.toLowerCase()}-fill)` : 'var(--fg-faint)' }">
    <span class="p-risk__steps" aria-hidden="true"><i v-for="step in RISK_STEPS" :key="step" :class="{ 'is-on': step <= risk.filled }" /></span>
    <span class="p-risk__label">{{ risk.label }}</span>
  </span>
</template>

<style scoped>
.p-risk {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  white-space: nowrap;
}

.p-risk__steps {
  display: inline-flex;
  gap: 2px;
}

.p-risk__steps i {
  width: 3px;
  height: 12px;
  border-radius: 1px;
  background: var(--fill-4);
}

.p-risk__steps i.is-on {
  background: var(--risk-fill);
}

.p-risk__label {
  color: var(--risk);
}
</style>
