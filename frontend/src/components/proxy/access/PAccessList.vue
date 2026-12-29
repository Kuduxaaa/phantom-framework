<script setup lang="ts">
/**
 * The workspace's access checks in the proxy sidebar: a status dot (pulsing
 * while running), the name, and how many requests it found exposed.
 * Picking one opens its matrix.
 */

import { computed } from 'vue'
import { useAccessStore } from '@/stores/access'

const emit = defineEmits<{ pick: [id: number] }>()

const access = useAccessStore()

function exposed(counts: Record<string, number>): number {
  return (counts.exposed ?? 0) + (counts.open ?? 0)
}
</script>

<template>
  <div class="p-access-list">
    <button
      v-for="check in access.checks.slice(0, 12)"
      :key="check.id"
      type="button"
      class="p-access-list__item"
      :class="{ 'is-active': access.activeId === check.id }"
      @click="emit('pick', check.id)"
    >
      <span class="p-access-list__dot" :class="[`is-${check.status}`]" />
      <span class="p-access-list__name">{{ check.name }}</span>
      <span v-if="exposed(check.counts)" class="p-access-list__exposed">{{ exposed(check.counts) }}</span>
    </button>
  </div>
</template>

<style scoped>
.p-access-list {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-access-list__item {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 30px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
  text-align: left;
}

.p-access-list__item:hover {
  background: var(--hover);
}

.p-access-list__item.is-active {
  background: var(--active);
  color: var(--fg);
}

.p-access-list__dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--fg-faint);
  flex-shrink: 0;
}

.p-access-list__dot.is-running {
  background: var(--accent);
  animation: p-access-pulse 1.4s ease-in-out infinite;
}

.p-access-list__dot.is-failed,
.p-access-list__dot.is-stopped {
  background: var(--err);
}

.p-access-list__name {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-access-list__exposed {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--err);
}

@keyframes p-access-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.35; }
}
</style>
