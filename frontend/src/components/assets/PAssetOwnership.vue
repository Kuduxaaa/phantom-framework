<script setup lang="ts">
/**
 * Whether the asset's owner was verified, in the inspector: unverified,
 * verified, disputed or not owned, how it was established (DNS TXT
 * record, HTTP file, registrar record, the program's scope, a contract,
 * other) and a short note. Only the user records it; it never changes
 * the workspace's scope.
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import type { AssetOwnership } from '@/api/assetTypes'
import { fmtRel } from '@/utils/time'

const props = defineProps<{ ownership: AssetOwnership }>()

const emit = defineEmits<{ save: [value: AssetOwnership] }>()

const STATES = [
  { value: 'unverified', label: 'Unverified' },
  { value: 'verified', label: 'Verified' },
  { value: 'disputed', label: 'Disputed' },
  { value: 'not_owned', label: 'Not owned' },
]

const METHODS = [
  { value: 'dns_txt', label: 'DNS TXT record' },
  { value: 'http_file', label: 'HTTP file' },
  { value: 'registrar', label: 'Registrar record' },
  { value: 'program_scope', label: 'Program scope' },
  { value: 'contract', label: 'Contract' },
  { value: 'other', label: 'Other' },
]

const state = ref<string>(props.ownership.ownership)
const method = ref<string>(props.ownership.ownership_method ?? 'program_scope')
const note = ref<string>(props.ownership.ownership_note ?? '')

watch(() => props.ownership, (value) => {
  state.value = value.ownership
  method.value = value.ownership_method ?? 'program_scope'
  note.value = value.ownership_note ?? ''
})

function save(): void {
  emit('save', {
    ownership:        state.value as AssetOwnership['ownership'],
    ownership_method: state.value === 'unverified' ? null : (method.value as AssetOwnership['ownership_method']),
    ownership_note:   note.value.trim() || null,
    ownership_at:     null,
  })
}
</script>

<template>
  <section class="p-ownership" aria-label="Ownership">
    <h3>Ownership <small v-if="ownership.ownership_at">· {{ fmtRel(new Date(ownership.ownership_at)) }}</small></h3>
    <div class="p-ownership__row">
      <label class="p-ownership__field"><span>State</span><PSelect v-model="state" :options="STATES" size="sm" /></label>
      <label v-if="state !== 'unverified'" class="p-ownership__field"><span>How</span><PSelect v-model="method" :options="METHODS" size="sm" /></label>
    </div>
    <input v-model="note" type="text" maxlength="300" placeholder="Note (for example the TXT value or the contract reference)" aria-label="Ownership note" />
    <PButton
      size="sm"
      variant="ghost"
      :disabled="state === ownership.ownership && (state === 'unverified' || method === ownership.ownership_method) && (note.trim() || null) === ownership.ownership_note"
      @click="save"
    >Save ownership</PButton>
  </section>
</template>

<style scoped>
.p-ownership {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
}

.p-ownership h3 small {
  font-weight: 400;
  color: var(--fg-faint);
}

.p-ownership__row {
  display: flex;
  gap: 6px;
}

.p-ownership__field {
  display: flex;
  flex-direction: column;
  gap: 3px;
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-ownership input {
  width: 100%;
  height: 28px;
  padding: 0 8px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font: inherit;
  font-size: var(--t-sm);
  color: var(--fg);
  outline: none;
}
</style>
