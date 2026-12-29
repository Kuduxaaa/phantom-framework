<script setup lang="ts">
/**
 * Severity as signal bars, so it reads without relying on its colour:
 * four for critical, down to none for info.
 */

import { computed } from 'vue'
import type { Severity } from '@/types'

interface Props {
  level: Severity | Lowercase<Severity>
}

const props = defineProps<Props>()

const BARS: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }

const name = computed<string>(() => String(props.level).toLowerCase())
const filled = computed<number>(() => BARS[name.value] ?? 0)
</script>

<template>
  <svg class="p-sevmark" width="14" height="12" viewBox="0 0 14 12" :style="{ color: `var(--sev-${name}-fill)` }" aria-hidden="true">
    <rect v-for="bar in 4" :key="bar" :x="(bar - 1) * 3.6" :y="12 - bar * 3" width="2.6" :height="bar * 3" rx="0.8" fill="currentColor" :opacity="bar <= filled ? 1 : 0.24" />
  </svg>
</template>

<style scoped>
.p-sevmark {
  flex-shrink: 0;
}
</style>
