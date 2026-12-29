<script setup lang="ts">
/**
 * Search field of the HTTP history toolbar. Escape clears it; the `/`
 * hint shows while it is empty. `focus()` is exposed for the pane's
 * keyboard shortcut. It narrows first when the toolbar runs out of room.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'

const search = defineModel<string>({ required: true })

const input = ref<HTMLInputElement | null>(null)

function focus(): void {
  input.value?.focus()
}

defineExpose({ focus })
</script>

<template>
  <label class="p-history__search">
    <PIcon name="search" :size="14" />
    <input ref="input" title="Words, a port or a status, or status:, method:, host:, path:, type:, body:, since:, until:" v-model="search" type="search" autocomplete="off" spellcheck="false" placeholder="Search" aria-label="Search history: words, a port or a status, or operators such as status: and body:" @keydown.esc="search = ''" />
    <kbd v-if="!search">/</kbd>
  </label>
</template>

<style scoped>
.p-history__search {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 0 1 320px;
  min-width: 180px;
  height: 32px;
  padding: 0 8px 0 12px;
  margin-right: 6px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  color: var(--fg-faint);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-history__search:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-history__search input {
  flex: 1;
  min-width: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-history__search input::placeholder {
  color: var(--fg-faint);
}

.p-history__search input::-webkit-search-cancel-button {
  display: none;
}

.p-history__search kbd {
  font-family: var(--font-sans);
  font-size: var(--t-xs);
  padding: 0 6px;
  border-radius: var(--r-1);
  background: var(--fill-2);
  color: var(--fg-subtle);
}
</style>
