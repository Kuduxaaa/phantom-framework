<script setup lang="ts">
/**
 * One value in the decoder: shown as text when it is readable UTF-8,
 * otherwise as a hex dump, with a per-value toggle, its size and copy.
 * Copy writes the text (or the hex digits for binary).
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useUiStore } from '@/stores/ui'
import { hexDump, isReadable, strictText, toHex } from '@/utils/decoder/bytes'

interface Props {
  bytes: Uint8Array
}

const props = defineProps<Props>()

const ui = useUiStore()

const readable = computed<boolean>(() => isReadable(props.bytes))
const view = ref<'text' | 'hex'>('text')

watch(readable, (value) => {
  view.value = value ? 'text' : 'hex'
}, { immediate: true })

const shown = computed<string>(() => (view.value === 'hex' ? hexDump(props.bytes) : strictText(props.bytes) ?? ''))

const size = computed<string>(() => {
  const length = props.bytes.length

  return length < 1024 ? `${length} B` : `${(length / 1024).toFixed(length < 10240 ? 1 : 0)} KiB`
})

async function copy(): Promise<void> {
  const text = view.value === 'text' ? strictText(props.bytes) : toHex(props.bytes)

  try {
    await navigator.clipboard.writeText(text ?? toHex(props.bytes))
    ui.notify('Copied')
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <div class="p-dvalue">
    <div class="p-dvalue__bar">
      <span class="p-dvalue__size">{{ size }}</span>
      <span v-if="!readable" class="p-dvalue__kind">binary</span>
      <span class="p-dvalue__spacer" />
      <div class="p-dvalue__views" role="tablist" aria-label="Show as">
        <button type="button" role="tab" :aria-selected="view === 'text'" :class="{ 'is-on': view === 'text' }" :disabled="strictText(bytes) === null" @click="view = 'text'">Text</button>
        <button type="button" role="tab" :aria-selected="view === 'hex'" :class="{ 'is-on': view === 'hex' }" @click="view = 'hex'">Hex</button>
      </div>
      <button type="button" class="p-dvalue__copy" aria-label="Copy value" title="Copy" @click="copy">
        <PIcon name="copy" :size="13" />
      </button>
    </div>

    <pre v-if="bytes.length" class="p-dvalue__body">{{ shown }}</pre>
    <p v-else class="p-dvalue__empty">Empty</p>
  </div>
</template>

<style scoped>
.p-dvalue {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.p-dvalue__bar {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 28px;
}

.p-dvalue__size {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-dvalue__kind {
  padding: 1px 6px;
  border-radius: var(--r-1);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 12%, transparent);
}

.p-dvalue__spacer {
  flex: 1;
}

.p-dvalue__views {
  display: flex;
  gap: 2px;
}

.p-dvalue__views button,
.p-dvalue__copy {
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-dvalue__views button:hover:not(:disabled),
.p-dvalue__copy:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-dvalue__views button.is-on {
  color: var(--fg);
  background: var(--surface-3);
}

.p-dvalue__views button:disabled {
  opacity: 0.4;
}

.p-dvalue__copy {
  display: inline-flex;
  align-items: center;
  padding: 0 6px;
}

.p-dvalue__body {
  max-height: 320px;
  margin: 4px 0 0;
  padding: 10px 12px;
  overflow: auto;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg-muted);
}

.p-dvalue__empty {
  margin: 4px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
