<script setup lang="ts">
/**
 * Live import preview from the backend: how many values will be stored,
 * what the cleaning options skip, the detected encoding, whether the
 * collection still fits, and the first values exactly as they will be
 * stored.
 */

import { computed } from 'vue'
import type { PayloadImportState } from '@/composables/usePayloadImport'

interface Props {
  state: PayloadImportState
}

const props = defineProps<Props>()

const stats = computed(() => {
  const preview = props.state.preview.value

  if (!preview) {
    return []
  }

  return [
    { label: 'Values', value: preview.count, strong: true },
    { label: 'Empty', value: preview.empties },
    { label: 'Duplicates', value: preview.duplicates },
    { label: 'Already in collection', value: preview.existing_duplicates },
    { label: 'Too long', value: preview.too_long },
  ].filter((item) => item.strong || item.value)
})
</script>

<template>
  <section class="p-imppre" aria-live="polite">
    <header class="p-imppre__head">
      <span>Preview</span>
      <span v-if="state.previewing.value" class="p-imppre__busy" />
      <span v-if="state.preview.value" class="p-imppre__encoding">{{ state.preview.value.encoding }}</span>
    </header>

    <p v-if="state.previewError.value" class="p-imppre__error">{{ state.previewError.value }}</p>

    <p v-else-if="!state.preview.value" class="p-imppre__empty">Paste text or choose a file to see what will be imported.</p>

    <template v-else>
      <div class="p-imppre__stats">
        <span v-for="item in stats" :key="item.label" :class="{ 'is-strong': item.strong }">
          <b>{{ item.value.toLocaleString() }}</b> {{ item.label }}
        </span>
      </div>

      <p v-if="!state.preview.value.fits" class="p-imppre__error">
        This would exceed the limit of {{ state.preview.value.item_limit.toLocaleString() }} items per collection.
      </p>

      <ol class="p-imppre__items">
        <li v-for="(value, index) in state.preview.value.items" :key="index">
          <span class="p-imppre__n">{{ index + 1 }}</span>
          <span class="p-imppre__v" :class="{ 'is-empty': !value }">{{ value ? value.replace(/\r?\n/g, '↵').replace(/\t/g, '⇥') : 'empty' }}</span>
        </li>
      </ol>

      <p v-if="state.preview.value.truncated" class="p-imppre__more">
        and {{ (state.preview.value.count - state.preview.value.items.length).toLocaleString() }} more
      </p>
    </template>
  </section>
</template>

<style scoped>
.p-imppre {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-imppre__head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-imppre__encoding {
  margin-left: auto;
  font-family: var(--font-mono);
  letter-spacing: 0;
  text-transform: none;
}

.p-imppre__busy {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent);
  animation: p-imppre-pulse 0.9s var(--ease) infinite alternate;
}

.p-imppre__stats {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-imppre__stats b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-imppre__stats .is-strong b {
  color: var(--fg);
}

.p-imppre__items {
  max-height: 260px;
  margin: 0;
  padding: 0;
  overflow: auto;
  list-style: none;
}

.p-imppre__items li {
  display: flex;
  gap: 12px;
  padding: 2px 0;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-imppre__n {
  flex-shrink: 0;
  width: 28px;
  text-align: right;
  color: var(--fg-faint);
}

.p-imppre__v {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: pre;
  color: var(--fg);
}

.p-imppre__v.is-empty {
  font-style: italic;
  color: var(--fg-faint);
}

.p-imppre__empty,
.p-imppre__more {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-imppre__error {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--err);
}

@keyframes p-imppre-pulse {
  to {
    opacity: 0.3;
  }
}
</style>
