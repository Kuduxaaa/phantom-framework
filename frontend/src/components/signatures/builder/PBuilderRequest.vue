<script setup lang="ts">
/**
 * What one request sends: method, paths, headers, whether redirects are
 * followed, and the payload set with the attack type that combines it.
 * Several payload sets are kept as written and edited in Source.
 */

import { computed } from 'vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PBuilderCard from './PBuilderCard.vue'
import PBuilderHeaders from './PBuilderHeaders.vue'
import PBuilderValues from './PBuilderValues.vue'
import { flag, payloadsEditable, text, texts, type DocMap } from '@/utils/signatureDoc'
import { pairs, payloadSet, setFlag, setList, setPairs, setPayloadSet, setText } from '@/utils/signatureEdits'

interface Props {
  request:  DocMap
  readonly: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ change: [] }>()

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((value) => ({ value, label: value }))

const ATTACKS = [
  { value: 'batteringram', label: 'Battering ram', hint: 'Every payload in every marked place at once' },
  { value: 'pitchfork',    label: 'Pitchfork',     hint: 'Payload sets in step' },
  { value: 'clusterbomb',  label: 'Cluster bomb',  hint: 'Every combination of the payload sets' },
]

const set = computed(() => payloadSet(props.request))

const method = computed<string>({
  get: () => text(props.request.method).toUpperCase() || 'GET',
  set: (value) => change(() => setText(props.request, 'method', value)),
})

const attack = computed<string>({
  get: () => text(props.request.attack) || 'batteringram',
  set: (value) => change(() => setText(props.request, 'attack', value)),
})

function change(edit: () => void): void {
  edit()
  emit('change')
}

function addPayloads(): void {
  change(() => {
    setPayloadSet(props.request, 'payload', [])

    if (!props.request.attack) {
      setText(props.request, 'attack', 'batteringram')
    }
  })
}
</script>

<template>
  <PBuilderCard title="What it sends" hint="Use {{payload}} in a path, header or body to place each payload.">
    <div class="p-bfield">
      <span>Method</span>
      <PSegmented v-model="method" :options="METHODS" label="Method" :disabled="readonly" />
    </div>

    <div class="p-bfield">
      <span>Paths</span>
      <PBuilderValues :values="texts(request.path)" label="path" placeholder="/?id={{payload}}" @change="(values) => change(() => setList(request, 'path', values))" />
    </div>

    <div class="p-bfield">
      <span>Headers</span>
      <PBuilderHeaders :pairs="pairs(request.headers)" @change="(next) => change(() => setPairs(request, 'headers', next))" />
    </div>

    <div class="p-bfield is-row">
      <span>Follow redirects</span>
      <PToggle :model-value="flag(request.redirects)" :disabled="readonly" aria-label="Follow redirects" @update:model-value="(value: boolean) => change(() => setFlag(request, 'redirects', value, false))" />
    </div>

    <template v-if="payloadsEditable(request)">
      <template v-if="set">
        <div class="p-bgrid">
          <label class="p-bfield">
            <span>Payload set</span>
            <input class="is-mono" :value="set.name" spellcheck="false" @change="change(() => setPayloadSet(request, ($event.target as HTMLInputElement).value || 'payload', set!.values))" />
          </label>

          <div class="p-bfield">
            <span>Attack</span>
            <PSegmented v-model="attack" :options="ATTACKS" label="Attack type" :disabled="readonly" />
          </div>
        </div>

        <div class="p-bfield">
          <span>Payloads · {{ set.values.length }}</span>
          <PBuilderValues :values="set.values" label="payload" placeholder="' OR 1=1--" @change="(values) => change(() => setPayloadSet(request, set!.name, values))" />
        </div>
      </template>

      <button v-else-if="!readonly" type="button" class="p-brequest__add" @click="addPayloads">Add a payload set</button>
    </template>

    <p v-else class="p-brequest__kept">This request has several payload sets. They are kept as written; edit them in Source.</p>
  </PBuilderCard>
</template>

<style scoped>
.p-brequest__add {
  align-self: flex-start;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-brequest__add:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-brequest__kept {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}
</style>
