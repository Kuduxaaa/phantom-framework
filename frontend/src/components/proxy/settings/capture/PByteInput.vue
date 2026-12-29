<script setup lang="ts">
/**
 * A size in bytes edited as a number with a unit (KiB, MiB, GiB). The
 * model is always bytes; the unit follows the value when it changes from
 * outside, and stays as chosen while typing.
 */

import { ref, watch } from 'vue'
import { fromUnit, toUnit, type ByteUnit } from '@/utils/captureLimits'

interface Props {
  label:     string
  invalid?:  boolean
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  invalid:  false,
  disabled: false,
})

const bytes = defineModel<number>({ required: true })

const amount = ref<number>(0)
const unit = ref<ByteUnit>('KiB')

watch(bytes, (value) => {
  if (fromUnit(amount.value, unit.value) !== value) {
    const parts = toUnit(value)

    amount.value = parts.value
    unit.value = parts.unit
  }
}, { immediate: true })

function update(): void {
  bytes.value = fromUnit(Number(amount.value) || 0, unit.value)
}
</script>

<template>
  <div class="p-byte-input" :class="{ 'is-invalid': invalid }">
    <input
      v-model.number="amount"
      type="number"
      min="0"
      step="any"
      inputmode="decimal"
      :aria-label="label"
      :disabled="disabled"
      @input="update"
    />
    <select v-model="unit" :aria-label="`${label} unit`" :disabled="disabled" @change="update">
      <option value="KiB">KiB</option>
      <option value="MiB">MiB</option>
      <option value="GiB">GiB</option>
    </select>
  </div>
</template>

<style scoped>
.p-byte-input {
  display: inline-flex;
  align-items: center;
  width: 190px;
  height: var(--ctl);
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-byte-input:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-byte-input.is-invalid {
  box-shadow: inset 0 0 0 1px var(--err);
}

.p-byte-input input {
  flex: 1;
  min-width: 0;
  height: 100%;
  padding: 0 12px;
  border: 0;
  outline: none;
  background: transparent;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
  appearance: textfield;
}

.p-byte-input input::-webkit-inner-spin-button,
.p-byte-input input::-webkit-outer-spin-button {
  appearance: none;
  margin: 0;
}

.p-byte-input select {
  height: 100%;
  padding: 0 10px;
  border: 0;
  outline: none;
  background: transparent;
  box-shadow: inset 1px 0 0 var(--line);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  cursor: pointer;
}
</style>
