<script setup lang="ts">
/**
 * Severity indicator: signal bars (`PSeverityMark`) with its name.
 *
 * Two presentations:
 *   - `dot`  → quieter text, for use inline.
 *   - `pill` → for tables and headings.
 */
import { computed } from 'vue'
import PSeverityMark from './PSeverityMark.vue'
import type { Severity } from '@/types'
import { enumLabel } from '@/utils/menus/finding'

interface Props {
  level: Severity | Lowercase<Severity>
  variant?: 'pill' | 'dot'
  size?: 'sm' | 'lg'
}

const props = withDefaults(defineProps<Props>(), {
  variant: 'pill',
  size: 'sm',
})

const shown = computed<string>(() => enumLabel(String(props.level)).toLowerCase())
</script>

<template>
  <span v-if="variant === 'dot'" class="p-severity-dot">
    <PSeverityMark :level="level" />
    {{ shown }}
  </span>
  <span v-else class="p-severity-badge" :class="{ 'is-lg': size === 'lg' }">
    <PSeverityMark :level="level" />
    {{ shown }}
  </span>
</template>

<style scoped>
.p-severity-dot {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg-muted);
  font-variant-numeric: tabular-nums;
  text-transform: capitalize;
}

.p-severity-badge {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  white-space: nowrap;
  text-transform: capitalize;
  color: var(--fg-muted);
}

.p-severity-badge.is-lg {
  font-size: var(--t-base);
  color: var(--fg);
}
</style>
