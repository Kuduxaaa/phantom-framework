<script setup lang="ts">
/**
 * How an import is read: format, separator (with a custom delimiter that
 * accepts escapes), the CSV column, the file encoding, cleaning options,
 * and whether it is added to the collection or replaces it.
 */

import type { PayloadFormat } from '@/api/payloadTypes'
import type { PayloadImportState } from '@/composables/usePayloadImport'
import { ENCODINGS, SEPARATORS } from '@/utils/payloads'

interface Props {
  state:    PayloadImportState
  existing: number
}

defineProps<Props>()

const FORMATS: { value: PayloadFormat; label: string }[] = [
  { value: 'txt',  label: 'Text' },
  { value: 'csv',  label: 'CSV' },
  { value: 'json', label: 'JSON' },
]
</script>

<template>
  <section class="p-impopt">
    <div class="p-impopt__row">
      <span class="p-impopt__label">Format</span>
      <div class="p-impopt__segments">
        <button
          v-for="item in FORMATS"
          :key="item.value"
          type="button"
          :class="{ 'is-on': state.format.value === item.value }"
          @click="state.format.value = item.value"
        >
          {{ item.label }}
        </button>
      </div>
    </div>

    <div v-if="state.format.value !== 'json'" class="p-impopt__row is-top">
      <span class="p-impopt__label">Separator</span>
      <div class="p-impopt__separators">
        <button
          v-for="item in SEPARATORS"
          :key="item.value"
          type="button"
          :title="item.hint"
          :class="{ 'is-on': state.separator.value === item.value }"
          @click="state.separator.value = item.value"
        >
          {{ item.label }}
        </button>

        <input
          v-if="state.separator.value === 'custom'"
          v-model="state.delimiter.value"
          class="p-impopt__delimiter"
          :class="{ 'is-invalid': state.delimiterError.value && state.delimiter.value }"
          placeholder="e.g. || or \r\n"
          spellcheck="false"
          aria-label="Custom delimiter"
        />
        <p v-if="state.delimiterError.value && state.delimiter.value" class="p-impopt__error">{{ state.delimiterError.value }}</p>
      </div>
    </div>

    <div v-if="state.format.value === 'csv'" class="p-impopt__row">
      <span class="p-impopt__label">Column</span>
      <div class="p-impopt__separators">
        <input
          v-model="state.csvColumn.value"
          class="p-impopt__delimiter"
          :placeholder="state.csvHeader.value ? 'Number or header name' : 'Column number, first by default'"
          spellcheck="false"
          aria-label="CSV column"
        />
      </div>
    </div>

    <div v-if="state.source.value === 'file'" class="p-impopt__row">
      <span class="p-impopt__label">Encoding</span>
      <div class="p-impopt__segments">
        <button
          v-for="item in ENCODINGS"
          :key="item.value"
          type="button"
          :class="{ 'is-on': state.encoding.value === item.value }"
          @click="state.encoding.value = item.value"
        >
          {{ item.label }}
        </button>
      </div>
    </div>

    <div class="p-impopt__row">
      <span class="p-impopt__label">Clean up</span>
      <div class="p-impopt__checks">
        <label><input v-model="state.trim.value" type="checkbox" /> Trim spaces</label>
        <label><input v-model="state.dropEmpty.value" type="checkbox" /> Drop empty</label>
        <label><input v-model="state.dedupe.value" type="checkbox" /> Skip duplicates</label>
        <label v-if="state.format.value === 'csv'"><input v-model="state.csvHeader.value" type="checkbox" /> First row is a header</label>
      </div>
    </div>

    <div v-if="existing" class="p-impopt__row">
      <span class="p-impopt__label">Existing</span>
      <div class="p-impopt__segments">
        <button type="button" :class="{ 'is-on': state.mode.value === 'append' }" @click="state.mode.value = 'append'">Keep {{ existing.toLocaleString() }}, add after</button>
        <button type="button" :class="{ 'is-on': state.mode.value === 'replace', 'is-danger': state.mode.value === 'replace' }" @click="state.mode.value = 'replace'">Replace all</button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.p-impopt {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-impopt__row {
  display: flex;
  align-items: center;
  gap: 12px;
}

.p-impopt__row.is-top {
  align-items: flex-start;
}

.p-impopt__row.is-top .p-impopt__label {
  padding-top: 6px;
}

.p-impopt__label {
  flex-shrink: 0;
  width: 72px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-impopt__segments,
.p-impopt__separators {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.p-impopt__segments button,
.p-impopt__separators button {
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.p-impopt__segments button:hover,
.p-impopt__separators button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-impopt__segments button.is-on,
.p-impopt__separators button.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-impopt__segments button.is-danger {
  color: var(--err);
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--err) 45%, transparent);
}

.p-impopt__delimiter {
  width: 140px;
  height: 28px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-impopt__delimiter.is-invalid {
  box-shadow: inset 0 0 0 1px var(--err);
}

.p-impopt__error {
  flex-basis: 100%;
  margin: 2px 0 0;
  font-size: var(--t-sm);
  color: var(--err);
}

.p-impopt__checks {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 16px;
}

.p-impopt__checks label {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-base);
  color: var(--fg-muted);
  cursor: pointer;
}

.p-impopt__checks input {
  accent-color: var(--fg);
}
</style>
