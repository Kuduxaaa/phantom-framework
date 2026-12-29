<script setup lang="ts">
/**
 * A token's claims as rows: registered claims with a short explanation
 * and human times for `exp`, `nbf` and `iat`, then the custom claims.
 */

import { computed } from 'vue'
import { CLAIMS, TIME_CLAIMS } from '@/utils/decoder/jwt'

interface Props {
  payload: unknown
}

const props = defineProps<Props>()

interface Row {
  key:     string
  value:   string
  note:    string | null
  time:    string | null
}

function show(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value)
}

const rows = computed<Row[]>(() => {
  if (!props.payload || typeof props.payload !== 'object' || Array.isArray(props.payload)) {
    return []
  }

  const entries = Object.entries(props.payload as Record<string, unknown>)
  const known = entries.filter(([key]) => key in CLAIMS)
  const custom = entries.filter(([key]) => !(key in CLAIMS))

  return [...known, ...custom].map(([key, value]) => ({
    key,
    value: show(value),
    note:  CLAIMS[key] ?? null,
    time:  TIME_CLAIMS.includes(key) && typeof value === 'number' ? new Date(value * 1000).toLocaleString() : null,
  }))
})
</script>

<template>
  <dl v-if="rows.length" class="p-tclaims">
    <div v-for="row in rows" :key="row.key" :class="{ 'is-known': row.note }">
      <dt>
        <code>{{ row.key }}</code>
        <span v-if="row.note">{{ row.note }}</span>
      </dt>
      <dd>
        <span class="p-tclaims__value">{{ row.value }}</span>
        <span v-if="row.time" class="p-tclaims__time">{{ row.time }}</span>
      </dd>
    </div>
  </dl>
  <p v-else class="p-tclaims__empty">The payload is not a JSON object.</p>
</template>

<style scoped>
.p-tclaims {
  display: flex;
  flex-direction: column;
  margin: 0;
}

.p-tclaims > div {
  display: grid;
  grid-template-columns: minmax(160px, 0.9fr) minmax(0, 1.4fr);
  gap: 16px;
  padding: 9px 0;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-tclaims > div:last-child {
  box-shadow: none;
}

.p-tclaims dt {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-tclaims dt code {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tclaims .is-known dt code {
  color: var(--fg);
}

.p-tclaims dt span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-tclaims dd {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  min-width: 0;
}

.p-tclaims__value {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  word-break: break-all;
  color: var(--fg-muted);
}

.p-tclaims__time {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-tclaims__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

@media (max-width: 639.98px) {
  .p-tclaims > div {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
