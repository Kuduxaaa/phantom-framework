<script setup lang="ts">
/**
 * Find bar of the message viewer: query, match count ("3 of 12"), case
 * and regex toggles, previous and next. Enter goes to the next match,
 * Shift+Enter to the previous one, Escape closes. It searches what the
 * view shows, so masked secrets stay hidden.
 */

import { nextTick, onMounted, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { MessageFindState } from '@/composables/useMessageFind'
import { MAX_MATCHES } from '@/utils/viewer/find'

interface Props {
  find: MessageFindState
}

const props = defineProps<Props>()

const input = ref<HTMLInputElement | null>(null)

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Enter') {
    event.preventDefault()

    if (event.shiftKey) {
      props.find.previous()
    } else {
      props.find.next()
    }
  } else if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    props.find.close()
  }
}

function focus(): void {
  void nextTick(() => {
    input.value?.focus()
    input.value?.select()
  })
}

onMounted(focus)

defineExpose({ focus })
</script>

<template>
  <div class="p-find" role="search" aria-label="Find in message">
    <PIcon name="search" :size="13" />
    <input
      ref="input"
      v-model="find.query.value"
      type="text"
      spellcheck="false"
      autocomplete="off"
      placeholder="Find in message"
      aria-label="Find in message"
      @keydown="onKey"
    />

    <span class="p-find__count" :class="{ 'is-error': find.error.value }" aria-live="polite">
      <template v-if="find.error.value">{{ find.error.value }}</template>
      <template v-else-if="find.query.value">
        {{ find.matches.value.length ? `${find.current.value + 1} of ${find.matches.value.length.toLocaleString()}${find.matches.value.length >= MAX_MATCHES ? '+' : ''}` : 'No matches' }}
      </template>
    </span>

    <button type="button" class="p-find__toggle" :class="{ 'is-on': find.caseSensitive.value }" :aria-pressed="find.caseSensitive.value" title="Match case" @click="find.caseSensitive.value = !find.caseSensitive.value">Aa</button>
    <button type="button" class="p-find__toggle" :class="{ 'is-on': find.regex.value }" :aria-pressed="find.regex.value" title="Regular expression" @click="find.regex.value = !find.regex.value">.*</button>

    <button type="button" class="p-find__button" aria-label="Previous match" title="Previous (Shift+Enter)" :disabled="!find.matches.value.length" @click="find.previous">
      <PIcon name="chevron-down" :size="13" class="is-up" />
    </button>
    <button type="button" class="p-find__button" aria-label="Next match" title="Next (Enter)" :disabled="!find.matches.value.length" @click="find.next">
      <PIcon name="chevron-down" :size="13" />
    </button>
    <button type="button" class="p-find__button" aria-label="Close find" title="Close (Esc)" @click="find.close">
      <PIcon name="close" :size="12" />
    </button>
  </div>
</template>

<style scoped>
.p-find {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 6px 10px 0;
  padding: 0 4px 0 10px;
  height: 32px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  color: var(--fg-faint);
  animation: p-find-in var(--dur) var(--ease-out);
}

.p-find:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-find input {
  flex: 1;
  min-width: 60px;
  border: 0;
  outline: none;
  background: transparent;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-find__count {
  font-size: var(--t-sm);
  white-space: nowrap;
  color: var(--fg-subtle);
}

.p-find__count.is-error {
  color: var(--err);
}

.p-find__toggle,
.p-find__button {
  height: 24px;
  min-width: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-find__toggle:hover,
.p-find__button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-find__toggle.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-find__button:disabled {
  opacity: 0.4;
}

.p-find__button :deep(.is-up) {
  transform: rotate(180deg);
}

@keyframes p-find-in {
  from {
    opacity: 0;
    transform: translateY(-3px);
  }
}
</style>
