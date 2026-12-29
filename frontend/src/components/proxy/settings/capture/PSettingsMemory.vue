<script setup lang="ts">
/**
 * "Memory" card: bytes kept per captured body and the budget all bodies
 * in flight share, with what is held right now and how many bodies the
 * budget cut short. Edited on a draft; the ranges mirror the backend.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PByteInput from './PByteInput.vue'
import PSettingsCard from '../PSettingsCard.vue'
import { useCaptureStore } from '@/stores/capture'
import { BODY_RANGE, BUDGET_RANGE, DEFAULT_BUDGET, formatSize, memoryError, rangeError } from '@/utils/captureLimits'

const TEXT = 'How much of each request and response body Phantom keeps, and how much all bodies being captured may hold together. Larger bodies are relayed in full and stored truncated.'

const capture = useCaptureStore()

const body = ref<number>(0)
const budget = ref<number>(0)

const saved = computed(() => ({ body: capture.settings?.max_body_bytes ?? 0, budget: capture.settings?.memory_budget_bytes ?? 0 }))
const dirty = computed<boolean>(() => body.value !== saved.value.body || budget.value !== saved.value.budget)
const error = computed<string | null>(() => memoryError(body.value, budget.value))
const bodyInvalid = computed<boolean>(() => rangeError(body.value, BODY_RANGE) !== null)
const budgetInvalid = computed<boolean>(() => !bodyInvalid.value && error.value !== null)
const isDefault = computed<boolean>(() => saved.value.body === capture.settings?.default_max_body_bytes && saved.value.budget === DEFAULT_BUDGET)

function reset(): void {
  body.value = saved.value.body
  budget.value = saved.value.budget
}

watch(saved, reset, { immediate: true })

async function save(): Promise<void> {
  await capture.saveCapture({ max_body_bytes: body.value, memory_budget_bytes: budget.value }, `Bodies keep up to ${formatSize(body.value)}`)
}

async function restoreDefaults(): Promise<void> {
  await capture.saveCapture({ max_body_bytes: null, memory_budget_bytes: null }, 'Memory limits back to defaults')
}
</script>

<template>
  <PSettingsCard icon="layers" title="Memory" :text="TEXT">
    <template v-if="capture.settings">
      <div class="p-memory__fields">
        <label>
          <span>Per body</span>
          <PByteInput v-model="body" label="Bytes kept per body" :invalid="bodyInvalid" :disabled="capture.saving" />
          <small>{{ formatSize(BODY_RANGE.min) }} to {{ formatSize(BODY_RANGE.max) }} · default {{ formatSize(capture.settings.default_max_body_bytes) }}</small>
        </label>

        <label>
          <span>All bodies in flight</span>
          <PByteInput v-model="budget" label="Memory budget" :invalid="budgetInvalid" :disabled="capture.saving" />
          <small>{{ formatSize(BUDGET_RANGE.min) }} to {{ formatSize(BUDGET_RANGE.max) }} · default {{ formatSize(DEFAULT_BUDGET) }}</small>
        </label>
      </div>

      <p v-if="error && dirty" class="p-memory__error">{{ error }}</p>

      <div class="p-memory__foot">
        <span class="p-memory__live">
          Holding <b>{{ formatSize(capture.counters?.buffered_bytes ?? 0) }}</b> now
          <template v-if="capture.counters?.budget_truncations">
            · <b>{{ capture.counters.budget_truncations.toLocaleString() }}</b> cut by the budget
          </template>
        </span>

        <div class="p-memory__actions">
          <template v-if="dirty">
            <PButton variant="ghost" :disabled="capture.saving" @click="reset">Discard</PButton>
            <PButton variant="accent" :disabled="capture.saving || Boolean(error)" @click="save">Save</PButton>
          </template>
          <PButton v-else-if="!isDefault" variant="ghost" :disabled="capture.saving" @click="restoreDefaults">Use defaults</PButton>
        </div>
      </div>
    </template>

    <div v-else class="p-memory__loading" role="status" aria-busy="true" aria-label="Loading"><span class="phantom-skeleton" aria-hidden="true" /></div>
  </PSettingsCard>
</template>

<style scoped>
.p-memory__fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 16px;
}

.p-memory__fields label {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-memory__fields span {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-memory__fields small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-memory__error {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--err);
}

.p-memory__foot {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 32px;
}

.p-memory__live {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-memory__live b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-memory__actions {
  display: flex;
  gap: 6px;
  margin-left: auto;
}

.p-memory__loading span {
  display: block;
  height: 80px;
  border-radius: var(--r-3);
}
</style>
