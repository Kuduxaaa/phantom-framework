<script setup lang="ts">
/**
 * One payload set: which position it feeds, where its values come from
 * (a payload collection, an inline list, a number range or empty
 * payloads) and the processing steps applied to each value. A typed `#`
 * in the address (`address`) is pointed out, since it cuts the address.
 */

import { computed, ref, watch } from 'vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PCollectionPicker from './PCollectionPicker.vue'
import PProcessingSteps from './PProcessingSteps.vue'
import type { PayloadSet, PayloadSource } from '@/api/intruderTypes'
import { SOURCE_KINDS, cutsAddress, listValues, sourceOfKind } from '@/utils/intruderSteps'

interface Props {
  label:     string
  count:     number | null
  hint?:     string
  address?:  boolean
  disabled?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  address:  false,
  hint:     '',
  disabled: false,
})

const set = defineModel<PayloadSet>({ required: true })

const kind = computed<PayloadSource['kind']>({
  get: () => set.value.source.kind,
  set: (value) => {
    set.value = { ...set.value, source: sourceOfKind(value, set.value.source) }
  },
})

const collectionId = computed<number | null>({
  get: () => (set.value.source.kind === 'collection' ? set.value.source.collection_id || null : null),
  set: (value) => {
    set.value = { ...set.value, source: { kind: 'collection', collection_id: value ?? 0 } }
  },
})

const listText = ref<string>(set.value.source.kind === 'list' ? set.value.source.values.join('\n') : '')

watch(() => set.value.source, (source) => {
  if (source.kind === 'list' && listValues(listText.value).join('\n') !== source.values.join('\n')) {
    listText.value = source.values.join('\n')
  }
})

watch(listText, (value) => {
  if (set.value.source.kind === 'list') {
    set.value = { ...set.value, source: { kind: 'list', values: listValues(value) } }
  }
})

const cut = computed<boolean>(() => props.address && cutsAddress(set.value))

function encode(): void {
  set.value = { ...set.value, processing: [...(set.value.processing ?? []), { op: 'url_encode', all: false }] }
}

function patchSource(field: string, value: string | number): void {
  set.value = { ...set.value, source: { ...set.value.source, [field]: value } as PayloadSource }
}
</script>

<template>
  <div class="p-set">
    <div class="p-set__head">
      <span class="p-set__label">{{ label }}</span>
      <span v-if="count !== null" class="p-set__count">{{ count.toLocaleString() }} {{ count === 1 ? 'payload' : 'payloads' }}</span>
      <PSegmented v-model="kind" :options="SOURCE_KINDS" label="Payload source" :disabled="disabled" />
    </div>

    <PCollectionPicker v-if="set.source.kind === 'collection'" v-model="collectionId" :hint="hint" :disabled="disabled" />

    <textarea
      v-else-if="set.source.kind === 'list'"
      v-model="listText"
      class="p-set__list"
      rows="5"
      spellcheck="false"
      placeholder="One payload per line"
      :readonly="disabled"
      aria-label="Payloads, one per line"
    />

    <div v-else-if="set.source.kind === 'numbers'" class="p-set__fields">
      <label>From <input type="number" :value="set.source.start" :readonly="disabled" @change="patchSource('start', Number(($event.target as HTMLInputElement).value))" /></label>
      <label>To <input type="number" :value="set.source.stop" :readonly="disabled" @change="patchSource('stop', Number(($event.target as HTMLInputElement).value))" /></label>
      <label>Step <input type="number" :value="set.source.step" :readonly="disabled" @change="patchSource('step', Number(($event.target as HTMLInputElement).value) || 1)" /></label>
      <label>Format <input :value="set.source.format" :readonly="disabled" spellcheck="false" placeholder="d, 04d, x" @change="patchSource('format', ($event.target as HTMLInputElement).value || 'd')" /></label>
    </div>

    <div v-else class="p-set__fields">
      <label>Count <input type="number" min="1" :value="set.source.count" :readonly="disabled" @change="patchSource('count', Math.max(1, Number(($event.target as HTMLInputElement).value) || 1))" /></label>
    </div>

    <p v-if="cut" class="p-set__note">
      A # is sent as written, and most servers ignore the address from there on.
      <button v-if="!disabled" type="button" @click="encode">URL-encode the payloads</button>
    </p>

    <PProcessingSteps v-model="set.processing" :disabled="disabled" />
  </div>
</template>

<style scoped>
.p-set {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--r-3);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-set__head {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.p-set__label {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
}

.p-set__count {
  margin-right: auto;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-set__list {
  width: 100%;
  min-height: 92px;
  padding: 8px 10px;
  border: 0;
  outline: none;
  resize: vertical;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.6;
  color: var(--fg);
}

.p-set__note {
  margin: 0;
  font-size: var(--t-base);
  color: var(--warn);
}

.p-set__note button {
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 3px;
}

.p-set__fields {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.p-set__fields label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-set__fields input {
  width: 84px;
  height: 30px;
  padding: 0 8px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}
</style>
