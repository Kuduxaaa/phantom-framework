<script setup lang="ts">
/**
 * An editable list of values (paths, payloads, words, patterns, status
 * codes): every value is its own field, edited in place; Enter in the
 * last field adds a new one, an emptied field is removed when it loses
 * focus. Emits the whole list on every change.
 */

import { nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'

interface Props {
  values:      string[]
  label:       string
  placeholder: string
  mono?:       boolean
}

const props = withDefaults(defineProps<Props>(), {
  mono: true,
})

const emit = defineEmits<{ change: [values: string[]] }>()

const list = ref<HTMLDivElement | null>(null)

function update(index: number, value: string): void {
  emit('change', props.values.map((item, at) => (at === index ? value : item)))
}

function prune(index: number): void {
  if (props.values[index] === '') {
    emit('change', props.values.filter((_item, at) => at !== index))
  }
}

async function add(): Promise<void> {
  emit('change', [...props.values, ''])
  await nextTick()

  const fields = list.value?.querySelectorAll('input')

  fields?.[fields.length - 1]?.focus()
}

function remove(index: number): void {
  emit('change', props.values.filter((_item, at) => at !== index))
}
</script>

<template>
  <div ref="list" class="p-bvalues" :class="{ 'is-mono': mono }">
    <div v-for="(value, index) in values" :key="index" class="p-bvalues__row">
      <span class="p-bvalues__index">{{ index + 1 }}</span>
      <input
        :value="value"
        :placeholder="placeholder"
        :aria-label="`${label} ${index + 1}`"
        spellcheck="false"
        @input="update(index, ($event.target as HTMLInputElement).value)"
        @blur="prune(index)"
        @keydown.enter.prevent="index === values.length - 1 && add()"
      />
      <button type="button" :aria-label="`Remove ${label} ${index + 1}`" @click="remove(index)">
        <PIcon name="close" :size="11" />
      </button>
    </div>

    <button type="button" class="p-bvalues__add" @click="add">
      <PIcon name="plus" :size="11" />
      Add {{ label }}
    </button>
  </div>
</template>

<style scoped>
.p-bvalues {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-bvalues__row {
  display: grid;
  grid-template-columns: 26px minmax(0, 1fr) 24px;
  align-items: center;
  height: 30px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-bvalues__row:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-bvalues__index {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  text-align: center;
  color: var(--fg-faint);
}

.p-bvalues input {
  min-width: 0;
  height: 100%;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-bvalues.is-mono input {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-bvalues__row button {
  width: 20px;
  height: 20px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease);
  position: relative;
}

.p-bvalues__row button::after {
  content: '';
  position: absolute;
  inset: -2px -2px;
}

.p-bvalues__row:hover button,
.p-bvalues__row:focus-within button {
  opacity: 1;
}

.p-bvalues__add {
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

.p-bvalues__add:hover {
  color: var(--fg);
  background: var(--hover);
}

fieldset:disabled .p-bvalues__add,
fieldset:disabled .p-bvalues__row button {
  display: none;
}
</style>
