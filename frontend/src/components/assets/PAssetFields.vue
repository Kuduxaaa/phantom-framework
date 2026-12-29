<script setup lang="ts">
/**
 * An asset's custom fields: the user's own key/value notes on it (owner,
 * environment, ticket). Edited as rows and saved together; the backend
 * replaces the map as a whole and bounds it (32 fields, 64-character
 * keys, 1,000-character values).
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'

const MAX_FIELDS = 32

const props = defineProps<{ fields: Record<string, string> }>()

const emit = defineEmits<{ save: [fields: Record<string, string>] }>()

const rows = ref<{ key: string; value: string }[]>([])

function reset(): void {
  rows.value = Object.entries(props.fields).map(([key, value]) => ({ key, value }))
}

watch(() => props.fields, reset, { immediate: true })

const result = computed<Record<string, string>>(() => Object.fromEntries(rows.value.filter((row) => row.key.trim()).map((row) => [row.key.trim(), row.value])))
const dirty = computed<boolean>(() => JSON.stringify(result.value) !== JSON.stringify(props.fields))
const duplicate = computed<boolean>(() => new Set(rows.value.map((row) => row.key.trim()).filter(Boolean)).size !== rows.value.filter((row) => row.key.trim()).length)
</script>

<template>
  <section class="p-asset-fields" aria-label="Custom fields">
    <h3>Custom fields</h3>
    <div v-for="(row, index) in rows" :key="index" class="p-asset-fields__row">
      <input v-model="row.key" maxlength="64" spellcheck="false" placeholder="Field" :aria-label="`Field ${index + 1} name`" />
      <input v-model="row.value" maxlength="1000" spellcheck="false" placeholder="Value" :aria-label="`Field ${index + 1} value`" />
      <button type="button" :aria-label="`Remove field ${row.key || index + 1}`" @click="rows.splice(index, 1)"><PIcon name="close" :size="12" /></button>
    </div>
    <div class="p-asset-fields__actions">
      <button v-if="rows.length < MAX_FIELDS" type="button" class="p-asset-fields__add" @click="rows.push({ key: '', value: '' })"><PIcon name="plus" :size="12" /> Add field</button>
      <span v-if="duplicate" class="p-asset-fields__problem">Two fields have the same name</span>
      <template v-if="dirty">
        <PButton variant="ghost" size="sm" @click="reset">Cancel</PButton>
        <PButton variant="accent" size="sm" :disabled="duplicate" @click="emit('save', result)">Save fields</PButton>
      </template>
    </div>
  </section>
</template>

<style scoped>
.p-asset-fields h3 {
  margin: 0 0 6px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-asset-fields__row {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) 26px;
  gap: 6px;
  margin-bottom: 4px;
}

.p-asset-fields input {
  min-width: 0;
  height: 28px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-asset-fields input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-asset-fields button:not(.p-asset-fields__add) {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 0;
  border-radius: var(--r-1);
  background: transparent;
  color: var(--fg-faint);
  cursor: pointer;
}

.p-asset-fields__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-asset-fields__add {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 6px;
  border: 0;
  border-radius: var(--r-1);
  background: transparent;
  font-size: var(--t-sm);
  color: var(--fg-muted);
  cursor: pointer;
}

.p-asset-fields__add:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-asset-fields__problem {
  flex: 1;
  font-size: var(--t-sm);
  color: var(--err);
}
</style>
