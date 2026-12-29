<script setup lang="ts">
/**
 * The details of a scope entry: what kind it is (read from the value
 * when left on Detect), its bounty eligibility, its first and last days,
 * and the program's own wording. Used to add an entry with details and
 * to edit one; the backend validates and normalizes again.
 */

import type { ScopeEligibility, ScopeKind } from '@/api/types'
import { t } from '@/i18n'
import type { EntryDetails } from '@/utils/scopeEntries'

interface Props {
  modelValue: EntryDetails
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:modelValue': [value: EntryDetails] }>()

const KINDS: ScopeKind[] = ['host', 'wildcard', 'ip', 'cidr', 'url', 'app', 'other']
const MARKS: ScopeEligibility[] = ['unknown', 'eligible', 'ineligible']

function set<K extends keyof EntryDetails>(key: K, value: EntryDetails[K]): void {
  emit('update:modelValue', { ...props.modelValue, [key]: value })
}
</script>

<template>
  <div class="p-entry-form">
    <label>
      <span>{{ t('workspace.scope.kind') }}</span>
      <select :value="modelValue.kind" @change="set('kind', ($event.target as HTMLSelectElement).value as ScopeKind | '')">
        <option value="">{{ t('workspace.scope.detect') }}</option>
        <option v-for="kind in KINDS" :key="kind" :value="kind">{{ t(`workspace.scope.kinds.${kind}`) }}</option>
      </select>
    </label>

    <label>
      <span>{{ t('workspace.scope.eligibilityLabel') }}</span>
      <select :value="modelValue.eligibility" @change="set('eligibility', ($event.target as HTMLSelectElement).value as ScopeEligibility)">
        <option v-for="mark in MARKS" :key="mark" :value="mark">{{ t(`workspace.scope.eligibility.${mark}`) }}</option>
      </select>
    </label>

    <label>
      <span>{{ t('workspace.scope.startsOn') }}</span>
      <input type="date" :value="modelValue.starts_on" @input="set('starts_on', ($event.target as HTMLInputElement).value)" />
    </label>

    <label>
      <span>{{ t('workspace.scope.endsOn') }}</span>
      <input type="date" :value="modelValue.ends_on" @input="set('ends_on', ($event.target as HTMLInputElement).value)" />
    </label>

    <label class="p-entry-form__note">
      <span>{{ t('workspace.scope.note') }}</span>
      <textarea rows="2" maxlength="1000" :value="modelValue.note" :placeholder="t('workspace.scope.notePlaceholder')" @input="set('note', ($event.target as HTMLTextAreaElement).value)" />
    </label>
  </div>
</template>

<style scoped>
.p-entry-form {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 10px;
  padding: 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
}

.p-entry-form label {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-entry-form__note {
  grid-column: 1 / -1;
}

.p-entry-form select,
.p-entry-form input,
.p-entry-form textarea {
  min-width: 0;
  padding: 5px 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg);
  box-shadow: inset 0 0 0 1px var(--line);
  font: inherit;
  font-size: var(--t-base);
  color: var(--fg);
  color-scheme: light dark;
}

.p-entry-form textarea {
  resize: vertical;
}

.p-entry-form :is(select, input, textarea):focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

@media (max-width: 639.98px) {
  .p-entry-form {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
