<script setup lang="ts">
/**
 * Something most people never need, folded behind one line: a title, a
 * short note saying what is inside or how it is set, and the content in
 * the default slot once opened.
 */

import PIcon from '@/components/atoms/PIcon.vue'

interface Props {
  title: string
  note?: string
  open?: boolean
}

withDefaults(defineProps<Props>(), { note: '', open: false })
</script>

<template>
  <details class="p-fold" :open="open">
    <summary>
      <PIcon name="chevron-right" :size="14" />
      <span>{{ title }}</span>
      <small v-if="note">{{ note }}</small>
    </summary>

    <div class="p-fold__body"><slot /></div>
  </details>
</template>

<style scoped>
.p-fold summary {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 40px;
  margin: 0 -10px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  cursor: pointer;
  list-style: none;
  transition: background var(--dur-fast) var(--ease);
}

.p-fold summary::-webkit-details-marker {
  display: none;
}

.p-fold summary:hover {
  background: var(--hover);
}

.p-fold summary:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-fold summary svg {
  flex-shrink: 0;
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-fold[open] > summary svg {
  transform: rotate(90deg);
}

.p-fold summary small {
  margin-left: auto;
  overflow: hidden;
  font-size: var(--t-base);
  font-weight: 400;
  white-space: nowrap;
  text-overflow: ellipsis;
  color: var(--fg-faint);
}

.p-fold__body {
  padding: 8px 0 20px;
}
</style>
