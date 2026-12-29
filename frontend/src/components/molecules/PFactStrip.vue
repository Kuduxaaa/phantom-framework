<script setup lang="ts">
/**
 * The few numbers that say what a page is about, in one row under its
 * heading: a value, what it counts, and a quiet word more when there is
 * one. The row wraps where there is no room.
 */

export interface Fact {
  label: string
  value: string
  hint?: string
  warn?: boolean
}

interface Props {
  facts: Fact[]
}

defineProps<Props>()
</script>

<template>
  <dl class="p-fact-strip">
    <div v-for="fact in facts" :key="fact.label">
      <dt>{{ fact.label }}</dt>
      <dd>{{ fact.value }}</dd>
      <dd v-if="fact.hint" class="p-fact-strip__hint" :class="{ 'is-warn': fact.warn }">{{ fact.hint }}</dd>
    </div>
  </dl>
</template>

<style scoped>
.p-fact-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(128px, 1fr));
  gap: 20px 0;
  margin: 0;
  padding: 20px 0;
  overflow: hidden;
  border-block: 1px solid var(--line-soft);
}

.p-fact-strip > div {
  position: relative;
  min-width: 0;
  padding: 0 20px;
  margin-left: -1px;
  border-left: 1px solid var(--line-soft);
}

.p-fact-strip > div:first-child {
  padding-left: 0;
  border-left-color: transparent;
}

.p-fact-strip dt {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-fact-strip dd {
  margin: 4px 0 0;
  overflow: hidden;
  font-size: var(--t-2xl);
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.02em;
  line-height: 1.25;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-fact-strip .p-fact-strip__hint {
  margin-top: 2px;
  font-size: var(--t-sm);
  font-weight: 400;
  letter-spacing: 0;
  color: var(--fg-faint);
}

.p-fact-strip .p-fact-strip__hint.is-warn {
  color: var(--warn);
}

@container (max-width: 560px) {
  .p-fact-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .p-fact-strip > div:nth-child(odd) {
    padding-left: 0;
    border-left-color: transparent;
  }
}
</style>
