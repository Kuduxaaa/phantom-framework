<script setup lang="ts">
/**
 * Request headers as name and value rows, edited in place. Rows without a
 * name are dropped when the headers are written back.
 */

import PIcon from '@/components/atoms/PIcon.vue'

interface Props {
  pairs: [string, string][]
}

const props = defineProps<Props>()

const emit = defineEmits<{ change: [pairs: [string, string][]] }>()

function update(index: number, part: 0 | 1, value: string): void {
  emit('change', props.pairs.map((pair, at) => (at === index ? (part === 0 ? [value, pair[1]] : [pair[0], value]) : pair)))
}

function remove(index: number): void {
  emit('change', props.pairs.filter((_pair, at) => at !== index))
}
</script>

<template>
  <div class="p-bheaders">
    <div v-for="(pair, index) in pairs" :key="index" class="p-bheaders__row">
      <input :value="pair[0]" placeholder="Header" aria-label="Header name" spellcheck="false" @change="update(index, 0, ($event.target as HTMLInputElement).value)" />
      <input :value="pair[1]" placeholder="Value" aria-label="Header value" spellcheck="false" @input="update(index, 1, ($event.target as HTMLInputElement).value)" />
      <button type="button" aria-label="Remove header" @click="remove(index)">
        <PIcon name="close" :size="11" />
      </button>
    </div>

    <button type="button" class="p-bheaders__add" @click="emit('change', [...pairs, ['X-Header', '']])">
      <PIcon name="plus" :size="11" />
      Add header
    </button>
  </div>
</template>

<style scoped>
.p-bheaders {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-bheaders__row {
  display: grid;
  grid-template-columns: minmax(0, 0.8fr) minmax(0, 1.6fr) 24px;
  align-items: center;
  gap: 4px;
}

.p-bheaders input {
  height: 30px;
  min-width: 0;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-bheaders input:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-bheaders__row button {
  width: 20px;
  height: 20px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  position: relative;
}

.p-bheaders__row button::after {
  content: '';
  position: absolute;
  inset: -2px -2px;
}

.p-bheaders__row button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-bheaders__add {
  align-self: flex-start;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-bheaders__add:hover {
  color: var(--fg);
  background: var(--hover);
}

fieldset:disabled .p-bheaders__add,
fieldset:disabled .p-bheaders__row button {
  display: none;
}
</style>
