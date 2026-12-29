<script setup lang="ts">
/**
 * One kind of tagged object on the tag page (requests, targets or
 * findings) as a card: label, count, an optional action, and the rows,
 * or a quiet line when nothing of that kind carries the tag.
 */

interface Props {
  title: string
  count: number
  empty: string
}

defineProps<Props>()
</script>

<template>
  <section class="p-tag-section">
    <header>
      <h2>{{ title }}</h2>
      <span class="p-tag-section__count">{{ count.toLocaleString() }}</span>
      <span class="p-tag-section__spacer" />
      <slot name="action" />
    </header>

    <ul v-if="count" class="p-tag-section__rows">
      <slot />
    </ul>

    <p v-else class="p-tag-section__empty">{{ empty }}</p>
  </section>
</template>

<style scoped>
.p-tag-section {
  padding: 18px 14px 12px;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-tag-section header {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 0 8px 10px;
}

.p-tag-section h2 {
  margin: 0;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-tag-section__count {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
}

.p-tag-section__spacer {
  flex: 1;
}

.p-tag-section__rows {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-tag-section__empty {
  margin: 0;
  padding: 4px 8px 10px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
