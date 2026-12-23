<script setup lang="ts">
/**
 * Severity indicator — Linear-style colored dot with capitalized label.
 *
 * Two presentations:
 *   - `dot`  → just dot + text, no chip background. Use inline.
 *   - `pill` → tinted pill with border + dot + text. Use in tables.
 */
import { computed } from 'vue'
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

const lower = computed<string>(() => String(props.level).toLowerCase())
const shown = computed<string>(() => enumLabel(String(props.level)).toLowerCase())

const dotColor = computed<string>(() => `var(--sev-${lower.value})`)
</script>

<template>
  <span v-if="variant === 'dot'" class="p-severity-dot">
    <span class="p-severity-dot__mark" :style="{ background: dotColor }" />
    {{ shown }}
  </span>
  <span v-else class="p-severity-badge" :class="{ 'is-lg': size === 'lg' }">
    <span class="p-severity-badge__dot" :style="{ background: dotColor }" />
    {{ shown }}
  </span>
</template>

<style scoped>
.p-severity-dot {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: var(--fg-muted);
  font-variant-numeric: tabular-nums;
  text-transform: capitalize;
}

.p-severity-dot__mark {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}

.p-severity-badge {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12.5px;
  white-space: nowrap;
  text-transform: capitalize;
  color: var(--fg-muted);
}

.p-severity-badge.is-lg {
  font-size: 13.5px;
  color: var(--fg);
}

.p-severity-badge__dot {
  width: 7px;
  height: 7px;
  flex-shrink: 0;
  border-radius: 50%;
}
</style>
