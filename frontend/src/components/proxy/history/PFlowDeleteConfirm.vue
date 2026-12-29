<script setup lang="ts">
/**
 * In-place confirmation for deleting requests from the history, floating
 * where the bulk bar sits. It says what goes with the requests; Enter
 * deletes and Esc keeps them. Keys are caught before the history's own
 * shortcuts, so Esc never clears the selection behind it.
 */

import { onBeforeUnmount, onMounted, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useFlowDeleteStore } from '@/stores/flowDelete'

const flowDelete = useFlowDeleteStore()

const confirmButton = ref<HTMLButtonElement | null>(null)

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Enter' && event.key !== 'Escape') {
    return
  }

  event.preventDefault()
  event.stopImmediatePropagation()

  if (event.key === 'Enter') {
    void flowDelete.confirm()
  } else {
    flowDelete.cancel()
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKeydown, true)
  confirmButton.value?.focus({ preventScroll: true })
})

onBeforeUnmount(() => window.removeEventListener('keydown', onKeydown, true))
</script>

<template>
  <div class="p-delete" role="alertdialog" aria-live="polite" :aria-label="`Delete ${flowDelete.label}`">
    <PIcon name="trash" :size="14" class="p-delete__icon" />

    <span class="p-delete__text">
      Delete <b>{{ flowDelete.label }}</b>?
      <span>{{ flowDelete.pending?.length === 1 ? 'Its tags, notes and WebSocket messages go with it.' : 'Their tags, notes and WebSocket messages go with them.' }}</span>
    </span>

    <button type="button" class="p-delete__keep" :disabled="flowDelete.busy" @click="flowDelete.cancel()">
      Keep
      <kbd>Esc</kbd>
    </button>

    <button ref="confirmButton" type="button" class="p-delete__go" :disabled="flowDelete.busy" @click="flowDelete.confirm()">
      {{ flowDelete.busy ? 'Deleting…' : 'Delete' }}
      <kbd>↵</kbd>
    </button>
  </div>
</template>

<style scoped>
.p-delete {
  position: absolute;
  left: 50%;
  bottom: 18px;
  z-index: 6;
  display: flex;
  align-items: center;
  gap: 6px;
  max-width: calc(100% - 32px);
  padding: 5px 5px 5px 14px;
  border-radius: var(--r-2);
  background: var(--floating);
  box-shadow:
    var(--shadow-floating),
    0 0 0 1px color-mix(in srgb, var(--err) 45%, var(--line-strong));
  transform: translateX(-50%);
}

.p-delete__icon {
  flex-shrink: 0;
  color: var(--err);
}

.p-delete__text {
  min-width: 0;
  padding: 0 6px 0 2px;
  font-size: var(--t-base);
  color: var(--fg-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-delete__text b {
  font-weight: 500;
  color: var(--fg);
}

.p-delete__text span {
  margin-left: 4px;
  color: var(--fg-faint);
}

.p-delete__keep,
.p-delete__go {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  white-space: nowrap;
  transition:
    background-color var(--dur-fast) var(--ease),
    opacity var(--dur-fast) var(--ease);
}

.p-delete__keep {
  color: var(--fg-muted);
}

.p-delete__keep:hover:not(:disabled) {
  background: var(--hover);
}

.p-delete__go {
  color: var(--on-solid);
  background: var(--danger-solid);
}

.p-delete__go:hover:not(:disabled) {
  background: var(--danger-solid-hover);
}

.p-delete__go:focus-visible {
  outline: none;
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--err) 35%, transparent);
}

.p-delete__keep:disabled,
.p-delete__go:disabled {
  opacity: 0.6;
}

.p-delete kbd {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 400;
  opacity: 0.7;
}
</style>
