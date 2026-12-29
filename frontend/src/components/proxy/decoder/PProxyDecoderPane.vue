<script setup lang="ts">
/**
 * Decoder: transform a value through a chain of steps, or inspect a JWT.
 * Everything runs in this browser tab; nothing is sent to the backend or
 * anywhere else, and nothing is stored (closing Phantom forgets it).
 * Undo and redo cover chain edits (Ctrl/⌘+Z, Shift+Ctrl/⌘+Z outside the
 * text fields, which keep their own undo).
 */

import { onBeforeUnmount, onMounted } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PDecoderChain from './PDecoderChain.vue'
import PTokenInspector from './PTokenInspector.vue'
import { useDecoderStore, type DecoderTab } from '@/stores/decoder'

const TABS: { value: DecoderTab; label: string }[] = [
  { value: 'chain', label: 'Decode' },
  { value: 'token', label: 'Token' },
]

const store = useDecoderStore()

function onKey(event: KeyboardEvent): void {
  const target = event.target as HTMLElement | null

  if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'z' || target?.closest('input, textarea, [contenteditable]')) {
    return
  }

  event.preventDefault()

  if (event.shiftKey) {
    store.redo()
  } else {
    store.undo()
  }
}

onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <div class="p-decoder">
    <div class="p-decoder__column">
      <header class="p-decoder__head">
        <PSegmented v-model="store.tab" :options="TABS" label="Decoder mode" />

        <span class="p-decoder__offline" title="Transformations run in this browser tab only; nothing is sent or stored">
          <i />
          Offline · nothing leaves this tab
        </span>

        <span class="p-decoder__spacer" />

        <template v-if="store.tab === 'chain'">
          <button type="button" :disabled="!store.history.past.length" title="Undo (Ctrl+Z)" aria-label="Undo" @click="store.undo()">
            <PIcon name="undo" :size="14" />
          </button>
          <button type="button" :disabled="!store.history.future.length" title="Redo (Shift+Ctrl+Z)" aria-label="Redo" @click="store.redo()">
            <PIcon name="redo" :size="14" />
          </button>
          <button type="button" class="is-text" :disabled="!store.input && !store.steps.length" @click="store.clear()">Clear</button>
        </template>
      </header>

      <Transition name="p-decoder-swap" mode="out-in">
        <PDecoderChain v-if="store.tab === 'chain'" key="chain" />
        <PTokenInspector v-else key="token" />
      </Transition>
    </div>
  </div>
</template>

<style scoped>
.p-decoder {
  flex: 1;
  min-height: 0;
  overflow: auto;
}

.p-decoder__column {
  display: flex;
  flex-direction: column;
  gap: 18px;
  max-width: 980px;
  margin: 0 auto;
  padding: 24px 28px 80px;
}

.p-decoder__head {
  display: flex;
  align-items: center;
  gap: 12px;
}

.p-decoder__offline {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-decoder__offline i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 18%, transparent);
}

.p-decoder__spacer {
  flex: 1;
}

.p-decoder__head button {
  height: 28px;
  min-width: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-decoder__head button.is-text {
  padding: 0 10px;
  font-size: var(--t-base);
  font-weight: 500;
}

.p-decoder__head button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-decoder__head button:disabled {
  opacity: 0.35;
}

.p-decoder-swap-enter-active,
.p-decoder-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-decoder-swap-enter-from {
  opacity: 0;
  transform: translateY(4px);
}

.p-decoder-swap-leave-to {
  opacity: 0;
}

@media (max-width: 639.98px) {
  .p-decoder__column {
    padding: 16px 14px 48px;
  }

  .p-decoder__offline {
    font-size: 0;
    gap: 0;
  }
}
</style>
