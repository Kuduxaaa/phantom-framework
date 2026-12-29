<script setup lang="ts">
/**
 * The two Comparer slots, A and B, with the swap button between them.
 *
 * A filled slot shows the method, the masked URL and the status of its
 * flow, and can be cleared. A slot whose flow was deleted from history
 * shows what it was, marked deleted. An empty slot explains how to fill
 * it. Swap is also on the S key.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import { useComparerStore } from '@/stores/comparer'
import { flowLabel } from '@/utils/comparer'
import { maskUrl } from '@/utils/secrets'

const comparer = useComparerStore()
</script>

<template>
  <div class="p-compare__slots">
    <div v-for="side in (['left', 'right'] as const)" :key="side" class="p-compare__slot" :class="{ 'is-empty': !comparer[side] && !comparer.missing[side] }">
      <span class="p-compare__side">{{ side === 'left' ? 'A' : 'B' }}</span>

      <template v-if="comparer[side]">
        <span class="tok-method" :class="`tok-method-${comparer[side]!.method.toLowerCase()}`">{{ comparer[side]!.method }}</span>
        <span class="p-compare__url" :title="maskUrl(comparer[side]!.url)">{{ flowLabel(comparer[side]!) }}</span>
        <span v-if="comparer[side]!.status_code" class="tok-status" :class="`tok-status-${String(comparer[side]!.status_code)[0]}`">
          {{ comparer[side]!.status_code }}
        </span>
        <button type="button" class="p-compare__x" :aria-label="`Clear ${side === 'left' ? 'A' : 'B'}`" @click="comparer.clear(side)">
          <PIcon name="close" :size="12" />
        </button>
      </template>

      <span v-else class="p-compare__hint">Right-click a request → Compare</span>
    </div>

    <button type="button" class="p-compare__swap" aria-label="Swap A and B" title="Swap A and B (S)" :disabled="!comparer.ids.left && !comparer.ids.right && !comparer.left && !comparer.right" @click="comparer.swap()">
      ⇄
    </button>
  </div>
</template>

<style scoped>
.p-compare__slots {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto;
  gap: 8px;
}

.p-compare__slot {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 40px;
  min-width: 0;
  padding: 0 6px 0 8px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
}

.p-compare__slot.is-empty {
  background: transparent;
  box-shadow: none;
  border: 1px dashed var(--line-strong);
}

.p-compare__side {
  width: 22px;
  height: 22px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  background: var(--surface-3);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-compare__slot .tok-method,
.p-compare__slot .tok-status {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
}

.p-compare__url {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.is-gone {
  color: var(--fg-faint);
  text-decoration: line-through;
}

.p-compare__gone {
  flex-shrink: 0;
  font-size: var(--t-xs);
  color: var(--warn);
}

.p-compare__hint {
  color: var(--fg-faint);
}

.p-compare__x {
  width: 26px;
  height: 26px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-compare__x:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-compare__swap {
  width: 40px;
  height: 40px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-lg);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-compare__swap:hover:not(:disabled) {
  color: var(--fg);
  transform: rotate(180deg);
}

@media (max-width: 639.98px) {
  .p-compare__slots {
    grid-template-columns: minmax(0, 1fr) auto;
  }

  .p-compare__slots > :nth-child(2) {
    grid-column: 1;
  }

  .p-compare__slots > :last-child {
    grid-column: 2;
    grid-row: 1 / span 2;
    align-self: center;
  }
}
</style>
