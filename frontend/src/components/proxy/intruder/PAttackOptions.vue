<script setup lang="ts">
/**
 * How fast and how carefully requests go out: concurrency, rate, jitter,
 * timeout, retries on network errors, how many answers in a row refusing
 * the session pause the attack (0: never), the session account every
 * request signs in as, redirects and Content-Length. The ranges mirror
 * the backend; a value outside them becomes the nearest allowed one, and
 * the field says so.
 */

import { onMounted, ref } from 'vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { sessionProfilesApi } from '@/api/resources'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import { useWorkspaceStore } from '@/stores/workspace'
import type { AttackOptions } from '@/api/intruderTypes'
import type { AttackDraftState } from '@/composables/useAttackDraft'

interface Props {
  state: AttackDraftState
}

const props = defineProps<Props>()

const workspace = useWorkspaceStore()
const accounts = ref<SessionProfile[]>([])
const corrected = ref<NumberField['key'] | null>(null)

onMounted(async () => {
  try {
    accounts.value = !workspace.ready ? [] : await sessionProfilesApi.list()
  } catch {
    accounts.value = []
  }
})

function setAccount(value: string): void {
  props.state.draft.options = { ...props.state.draft.options, session_profile_id: value ? Number(value) : null }
}

interface NumberField {
  key:  'concurrency' | 'rate' | 'jitter_ms' | 'timeout' | 'retries' | 'auth_failures'
  label: string
  unit: string
  min:  number
  max:  number
  step: number
}

const FIELDS: NumberField[] = [
  { key: 'concurrency', label: 'Concurrency', unit: 'at once', min: 1,   max: 20,     step: 1 },
  { key: 'rate',        label: 'Rate',        unit: 'per second', min: 0.5, max: 50, step: 0.5 },
  { key: 'jitter_ms',   label: 'Jitter',      unit: 'ms',     min: 0,   max: 10_000, step: 50 },
  { key: 'timeout',     label: 'Timeout',     unit: 's',      min: 1,   max: 120,    step: 1 },
  { key: 'retries',     label: 'Retries',     unit: 'on network errors', min: 0, max: 5, step: 1 },
  { key: 'auth_failures', label: 'Pause after', unit: '401s in a row (0: never)', min: 0, max: 1000, step: 1 },
]

/**
 * Take a typed number, clamped to its range; the field shows what was
 * taken, and its range when that is not what was typed.
 */
function setNumber(field: NumberField, input: HTMLInputElement): void {
  const number = Number(input.value)

  corrected.value = null

  if (!input.value.trim() || !Number.isFinite(number)) {
    input.value = String(props.state.draft.options[field.key])

    return
  }

  const clamped = Math.min(field.max, Math.max(field.min, number))

  const taken = field.key === 'rate' ? clamped : Math.round(clamped)

  props.state.draft.options = { ...props.state.draft.options, [field.key]: taken }
  input.value = String(taken)
  corrected.value = clamped === number ? null : field.key
}

function setFlag(key: keyof Pick<AttackOptions, 'follow_redirects' | 'update_content_length' | 'baseline'>, value: boolean): void {
  props.state.draft.options = { ...props.state.draft.options, [key]: value }
}
</script>

<template>
  <section class="p-attack-options">
    <h3>Options</h3>

    <div class="p-attack-options__grid">
      <label v-for="field in FIELDS" :key="field.key">
        <span>{{ field.label }}</span>
        <input
          type="number"
          :min="field.min"
          :max="field.max"
          :step="field.step"
          :value="state.draft.options[field.key]"
          :readonly="!state.editable.value"
          @change="setNumber(field, $event.target as HTMLInputElement)"
        />
        <small v-if="corrected === field.key" class="is-corrected" role="status">Allowed: {{ field.min }} to {{ field.max }}</small>
        <small v-else>{{ field.unit }}</small>
      </label>
    </div>

    <label v-if="accounts.length" class="p-attack-options__account">
      <span>Sign in as</span>
      <select
        :value="state.draft.options.session_profile_id ? String(state.draft.options.session_profile_id) : ''"
        :disabled="!state.editable.value"
        @change="setAccount(($event.target as HTMLSelectElement).value)"
      >
        <option value="">No account</option>
        <option v-for="item in accounts" :key="item.id" :value="String(item.id)">{{ item.role ? `${item.name} · ${item.role}` : item.name }}</option>
      </select>
      <small>Each request carries the headers and cookies of the account; a target that keeps refusing it pauses the attack and marks the account expired.</small>
    </label>

    <div class="p-attack-options__flags">
      <label><PToggle :model-value="state.draft.options.follow_redirects" :disabled="!state.editable.value" @update:model-value="(value: boolean) => setFlag('follow_redirects', value)" /> Follow redirects (each hop checked against scope)</label>
      <label><PToggle :model-value="state.draft.options.update_content_length" :disabled="!state.editable.value" @update:model-value="(value: boolean) => setFlag('update_content_length', value)" /> Update Content-Length</label>
      <label><PToggle :model-value="state.draft.options.baseline !== false" :disabled="!state.editable.value" @update:model-value="(value: boolean) => setFlag('baseline', value)" /> Send the original request first (the "Original" row to compare against)</label>
    </div>
  </section>
</template>

<style scoped>
.p-attack-options {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-attack-options h3 {
  margin: 0;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-attack-options__grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 10px;
}

.p-attack-options__grid label {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-attack-options__grid input {
  height: 32px;
  padding: 0 10px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-attack-options__grid small {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-attack-options__grid small.is-corrected {
  color: var(--fg);
}

.p-attack-options__flags {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-attack-options__flags label {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-attack-options__account {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-attack-options__account select {
  height: 32px;
  max-width: 360px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-attack-options__account small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
