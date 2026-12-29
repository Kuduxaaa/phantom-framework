<script setup lang="ts">
/**
 * One matcher: what it compares (words, a regex or status codes), in
 * which part of the response, whether any or all values must match, and
 * whether a match is inverted. Matchers the builder cannot represent
 * (dsl, or with extra keys) are shown as written and kept untouched.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PBuilderValues from './PBuilderValues.vue'
import { MATCHER_VALUES, flag, matcherEditable, text, texts, type DocMap, type EditableMatcher } from '@/utils/signatureDoc'
import { setFlag, setList, setMatcherType, setText } from '@/utils/signatureEdits'
import { emitYaml } from '@/utils/yamlEmit'

interface Props {
  matcher:  DocMap
  index:    number
  readonly: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  change:  []
  replace: [matcher: DocMap]
  remove:  []
}>()

const TYPES: { value: EditableMatcher; label: string }[] = [
  { value: 'word',   label: 'Words' },
  { value: 'regex',  label: 'Regex' },
  { value: 'status', label: 'Status code' },
]

const PARTS = ['body', 'header', 'all', 'raw', 'response', 'request']

const CONDITIONS = [
  { value: 'or',  label: 'Any value' },
  { value: 'and', label: 'All values' },
]

const editable = computed<boolean>(() => matcherEditable(props.matcher))
const type = computed<EditableMatcher>(() => text(props.matcher.type) as EditableMatcher)
const valueKey = computed<string>(() => MATCHER_VALUES[type.value] ?? 'words')
const values = computed<string[]>(() => texts(props.matcher[valueKey.value]))

const typeModel = computed<EditableMatcher>({
  get: () => type.value,
  set: (next) => emit('replace', setMatcherType(props.matcher, next)),
})

const condition = computed<string>({
  get: () => text(props.matcher.condition) || 'or',
  set: (next) => change(() => setText(props.matcher, 'condition', next)),
})

function change(edit: () => void): void {
  edit()
  emit('change')
}
</script>

<template>
  <div class="p-bmatcher" :class="{ 'is-negative': flag(matcher.negative) }">
    <header>
      <span class="p-bmatcher__index">{{ index + 1 }}</span>

      <PSegmented v-if="editable" v-model="typeModel" :options="TYPES" label="Matcher type" :disabled="readonly" />
      <span v-else class="p-bmatcher__kept">{{ text(matcher.type) || 'Matcher' }} · kept as written</span>

      <button v-if="!readonly" type="button" class="p-bmatcher__remove" aria-label="Remove matcher" @click="emit('remove')">
        <PIcon name="close" :size="12" />
      </button>
    </header>

    <template v-if="editable">
      <div class="p-bmatcher__options">
        <label v-if="type !== 'status'" class="p-bfield">
          <span>In</span>
          <select :value="text(matcher.part) || 'body'" @change="change(() => setText(matcher, 'part', ($event.target as HTMLSelectElement).value))">
            <option v-for="part in PARTS" :key="part" :value="part">{{ part }}</option>
          </select>
        </label>

        <div v-if="values.length > 1" class="p-bfield">
          <span>Match</span>
          <PSegmented v-model="condition" :options="CONDITIONS" label="Values condition" :disabled="readonly" />
        </div>

        <div class="p-bfield is-row">
          <span>Invert</span>
          <PToggle :model-value="flag(matcher.negative)" :disabled="readonly" aria-label="Invert" @update:model-value="(value: boolean) => change(() => setFlag(matcher, 'negative', value))" />
        </div>
      </div>

      <PBuilderValues
        :values="values"
        :label="type === 'status' ? 'status code' : type === 'regex' ? 'pattern' : 'word'"
        :placeholder="type === 'status' ? '200' : type === 'regex' ? 'SQL syntax.*MySQL' : 'Index of /'"
        @change="(next) => change(() => setList(matcher, valueKey, next))"
      />
    </template>

    <pre v-else class="p-bmatcher__yaml">{{ emitYaml(matcher).trimEnd() }}</pre>
  </div>
</template>

<style scoped>
.p-bmatcher {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-bmatcher.is-negative {
  box-shadow: inset 0 0 0 1px var(--line-soft);
}

.p-bmatcher header {
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-bmatcher__index {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-bmatcher__kept {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-bmatcher__remove {
  margin-left: auto;
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-bmatcher__remove:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-bmatcher__options {
  display: flex;
  align-items: flex-end;
  flex-wrap: wrap;
  gap: 16px;
}

.p-bmatcher__options .p-bfield.is-row {
  gap: 10px;
  height: 32px;
}

.p-bmatcher__yaml {
  margin: 0;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.6;
  white-space: pre-wrap;
  color: var(--fg-subtle);
}
</style>
