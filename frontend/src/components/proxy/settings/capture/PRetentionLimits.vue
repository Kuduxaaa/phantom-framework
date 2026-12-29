<script setup lang="ts">
/**
 * The three retention limits of a draft policy, each switched on or off
 * on its own (off is "no limit"): flows kept per workspace, stored body bytes
 * per workspace, and age in days. Edits go straight into the given draft.
 */

import PToggle from '@/components/atoms/PToggle.vue'
import PByteInput from './PByteInput.vue'
import type { RetentionPolicy } from '@/api/captureTypes'
import { GIB, MAX_AGE_DAYS } from '@/utils/captureLimits'

interface Props {
  policy:   RetentionPolicy
  disabled: boolean
}

const props = defineProps<Props>()

function toggle(key: 'max_flows' | 'max_body_bytes' | 'max_age_days', on: boolean): void {
  const defaults = { max_flows: 10_000, max_body_bytes: GIB, max_age_days: 30 }

  props.policy[key] = on ? defaults[key] : null
}

function setNumber(key: 'max_flows' | 'max_age_days', value: string): void {
  const parsed = Number.parseInt(value, 10)

  props.policy[key] = Number.isFinite(parsed) ? parsed : 0
}
</script>

<template>
  <div class="p-limits">
    <div class="p-limits__row">
      <PToggle :model-value="policy.max_flows !== null" :disabled="disabled" aria-label="Limit flows" @update:model-value="toggle('max_flows', $event)" />
      <span class="p-limits__label">Keep at most</span>
      <input
        v-if="policy.max_flows !== null"
        :value="policy.max_flows"
        type="number"
        min="1"
        class="p-limits__input"
        aria-label="Maximum flows"
        :disabled="disabled"
        @input="setNumber('max_flows', ($event.target as HTMLInputElement).value)"
      />
      <span class="p-limits__unit">{{ policy.max_flows !== null ? 'flows' : 'flows: no limit' }}</span>
    </div>

    <div class="p-limits__row">
      <PToggle :model-value="policy.max_body_bytes !== null" :disabled="disabled" aria-label="Limit stored bodies" @update:model-value="toggle('max_body_bytes', $event)" />
      <span class="p-limits__label">Store at most</span>
      <PByteInput v-if="policy.max_body_bytes !== null" v-model="policy.max_body_bytes" label="Maximum stored body bytes" :disabled="disabled" />
      <span class="p-limits__unit">{{ policy.max_body_bytes !== null ? 'of bodies' : 'bodies: no limit' }}</span>
    </div>

    <div class="p-limits__row">
      <PToggle :model-value="policy.max_age_days !== null" :disabled="disabled" aria-label="Limit age" @update:model-value="toggle('max_age_days', $event)" />
      <span class="p-limits__label">Delete after</span>
      <input
        v-if="policy.max_age_days !== null"
        :value="policy.max_age_days"
        type="number"
        min="1"
        :max="MAX_AGE_DAYS"
        class="p-limits__input"
        aria-label="Maximum age in days"
        :disabled="disabled"
        @input="setNumber('max_age_days', ($event.target as HTMLInputElement).value)"
      />
      <span class="p-limits__unit">{{ policy.max_age_days !== null ? 'days' : 'age: no limit' }}</span>
    </div>
  </div>
</template>

<style scoped>
.p-limits {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-limits__row {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 36px;
}

.p-limits__label {
  width: 96px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-limits__unit {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-limits__input {
  width: 120px;
  height: var(--ctl);
  padding: 0 12px;
  border: 0;
  outline: none;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
  appearance: textfield;
}

.p-limits__input:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-limits__input::-webkit-inner-spin-button,
.p-limits__input::-webkit-outer-spin-button {
  appearance: none;
  margin: 0;
}
</style>
