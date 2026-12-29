<script setup lang="ts">
/**
 * Add payloads by hand: type or paste, one value per line by default, or
 * the whole text as a single value (for multi-line payloads). Ctrl+Enter
 * adds. For files and other separators use Import.
 */

import { computed, ref } from 'vue'
import { usePayloadActions } from '@/composables/usePayloadActions'

interface Props {
  collectionId: number
}

const props = defineProps<Props>()

const actions = usePayloadActions()

const text = ref<string>('')
const single = ref<boolean>(false)
const busy = ref<boolean>(false)

const values = computed<string[]>(() => {
  if (!text.value) {
    return []
  }

  return single.value ? [text.value] : text.value.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n')
})

async function add(): Promise<void> {
  if (!values.value.length || busy.value) {
    return
  }

  busy.value = true

  if (await actions.append(props.collectionId, { items: values.value, source: { kind: 'manual' } })) {
    text.value = ''
  }

  busy.value = false
}
</script>

<template>
  <form class="p-payadd" @submit.prevent="add">
    <textarea
      v-model="text"
      :rows="Math.min(6, Math.max(1, text.split('\n').length))"
      spellcheck="false"
      placeholder="Add payloads, one per line"
      aria-label="New payloads"
      @keydown.ctrl.enter.prevent="add"
      @keydown.meta.enter.prevent="add"
    />

    <div v-if="text" class="p-payadd__row">
      <label v-if="text.includes('\n')" class="p-payadd__single">
        <input v-model="single" type="checkbox" />
        Keep as one value
      </label>
      <span class="p-payadd__spacer" />
      <span v-if="values.length" class="p-payadd__count">{{ values.length.toLocaleString() }} {{ values.length === 1 ? 'value' : 'values' }}</span>
      <button type="submit" :disabled="!values.length || busy">Add</button>
    </div>
  </form>
</template>

<style scoped>
.p-payadd {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  background: var(--field);
  box-shadow: inset 0 0 0 1px var(--field-line);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-payadd:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-payadd textarea {
  border: 0;
  outline: none;
  resize: none;
  background: transparent;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg);
}

.p-payadd textarea::placeholder {
  color: var(--fg-faint);
}

.p-payadd__row {
  display: flex;
  align-items: center;
  gap: 12px;
}

.p-payadd__spacer {
  flex: 1;
}

.p-payadd__single {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
  cursor: pointer;
}

.p-payadd__single input {
  accent-color: var(--fg);
}

.p-payadd__count {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-payadd button {
  height: 28px;
  padding: 0 14px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--bg);
  background: var(--fg);
  transition: opacity var(--dur-fast) var(--ease);
}

.p-payadd button:disabled {
  opacity: 0.3;
}
</style>
