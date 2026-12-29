<script setup lang="ts">
/**
 * Diff summary at the end of the Comparer controls.
 *
 * Shows "Identical", the added, removed and changed line counts, or in
 * the bytes view the number of 16-byte rows that differ, and the buttons
 * that jump to the previous or next change (also P / N and Shift+F7 /
 * F7).
 */

import PIcon from '@/components/atoms/PIcon.vue'

interface Props {
  identical: boolean
  added:     number
  removed:   number
  changed:   number
  changes:   number
  byteRows?: number | null
}

withDefaults(defineProps<Props>(), { byteRows: null })

const emit = defineEmits<{ jump: [step: number] }>()
</script>

<template>
  <span v-if="identical" class="p-compare__same"><PIcon name="check" :size="12" /> Identical</span>
  <span v-else-if="byteRows !== null" class="p-compare__stats">
    <b class="is-chg">{{ byteRows.toLocaleString() }} {{ byteRows === 1 ? 'row differs' : 'rows differ' }}</b>
  </span>
  <span v-else class="p-compare__stats">
    <b class="is-add">+{{ added }}</b>
    <b class="is-del">−{{ removed }}</b>
    <b class="is-chg">~{{ changed }}</b>
  </span>

  <button type="button" class="p-compare__nav" aria-label="Previous change" title="Previous change (P)" :disabled="!changes" @click="emit('jump', -1)">↑</button>
  <button type="button" class="p-compare__nav" aria-label="Next change" title="Next change (N)" :disabled="!changes" @click="emit('jump', 1)">↓</button>
</template>

<style scoped>
.p-compare__stats {
  display: flex;
  gap: 10px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.is-add {
  color: var(--ok);
}

.is-del {
  color: var(--err);
}

.is-chg {
  color: var(--warn);
}

.p-compare__same {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-base);
  color: var(--ok);
}

.p-compare__nav {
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

.p-compare__nav:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}
</style>
