<script setup lang="ts">
/**
 * What one request looks for: its matchers and how they combine, and the
 * values it extracts from a matching response.
 */

import { computed } from 'vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PBuilderCard from './PBuilderCard.vue'
import PBuilderExtractor from './PBuilderExtractor.vue'
import PBuilderMatcher from './PBuilderMatcher.vue'
import { isMap, text, type DocMap, type EditableMatcher } from '@/utils/signatureDoc'
import { newExtractor, newMatcher, setText } from '@/utils/signatureEdits'
import type { DocValue } from '@/utils/yamlLite'

interface Props {
  request:  DocMap
  readonly: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ change: [] }>()

const COMBINE = [
  { value: 'or',  label: 'Any matcher' },
  { value: 'and', label: 'All matchers' },
]

const ADD: { type: EditableMatcher; label: string }[] = [
  { type: 'word',   label: 'Words' },
  { type: 'regex',  label: 'Regex' },
  { type: 'status', label: 'Status code' },
]

const matchers = computed<DocMap[]>(() => (Array.isArray(props.request.matchers) ? props.request.matchers.filter(isMap) : []))
const extractors = computed<DocMap[]>(() => (Array.isArray(props.request.extractors) ? props.request.extractors.filter(isMap) : []))

const combine = computed<string>({
  get: () => text(props.request['matchers-condition']) || 'or',
  set: (value) => change(() => setText(props.request, 'matchers-condition', value)),
})

function change(edit: () => void): void {
  edit()
  emit('change')
}

function list(key: 'matchers' | 'extractors'): DocValue[] {
  if (!Array.isArray(props.request[key])) {
    props.request[key] = []
  }

  return props.request[key] as DocValue[]
}

function replaceAt(key: 'matchers' | 'extractors', item: DocMap, next: DocMap | null): void {
  change(() => {
    const items = list(key)
    const index = items.indexOf(item)

    if (index >= 0) {
      items.splice(index, 1, ...(next ? [next] : []))
    }

    if (!items.length && key === 'extractors') {
      delete props.request.extractors
    }
  })
}
</script>

<template>
  <PBuilderCard title="What it looks for" hint="A response that passes the matchers becomes a finding.">
    <template #actions>
      <PSegmented v-if="matchers.length > 1" v-model="combine" :options="COMBINE" label="Combine matchers" :disabled="readonly" />
    </template>

    <TransitionGroup name="p-bcheck" tag="div" class="p-bchecks">
      <PBuilderMatcher
        v-for="(matcher, index) in matchers"
        :key="index"
        :matcher="matcher"
        :index="index"
        :readonly="readonly"
        @change="emit('change')"
        @replace="(next) => replaceAt('matchers', matcher, next)"
        @remove="replaceAt('matchers', matcher, null)"
      />
    </TransitionGroup>

    <div v-if="!readonly" class="p-bchecks__add">
      <span>Add matcher</span>
      <button v-for="item in ADD" :key="item.type" type="button" @click="change(() => list('matchers').push(newMatcher(item.type)))">{{ item.label }}</button>
    </div>

    <div class="p-bchecks__extract">
      <span class="p-bchecks__label">Extract</span>

      <PBuilderExtractor
        v-for="(extractor, index) in extractors"
        :key="index"
        :extractor="extractor"
        :readonly="readonly"
        @change="emit('change')"
        @remove="replaceAt('extractors', extractor, null)"
      />

      <div v-if="!readonly" class="p-bchecks__add">
        <button type="button" @click="change(() => list('extractors').push(newExtractor()))">Add regex extractor</button>
      </div>
      <p v-else-if="!extractors.length" class="p-bchecks__none">Nothing is extracted.</p>
    </div>
  </PBuilderCard>
</template>

<style scoped>
.p-bchecks,
.p-bchecks__extract {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-bchecks__label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-bchecks__add {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.p-bchecks__add span {
  margin-right: 4px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-bchecks__add button {
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-bchecks__add button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-bchecks__none {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-bcheck-enter-active,
.p-bcheck-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-bcheck-enter-from,
.p-bcheck-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
</style>
