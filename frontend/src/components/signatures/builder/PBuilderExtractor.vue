<script setup lang="ts">
/**
 * One regex extractor: the value it names, the part of the response it
 * reads, the capture group it keeps and its patterns. Other extractor
 * kinds are shown as written and kept untouched.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PBuilderValues from './PBuilderValues.vue'
import { extractorEditable, text, texts, type DocMap } from '@/utils/signatureDoc'
import { setList, setText } from '@/utils/signatureEdits'
import { emitYaml } from '@/utils/yamlEmit'

interface Props {
  extractor: DocMap
  readonly:  boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  change: []
  remove: []
}>()

const PARTS = ['body', 'header', 'all', 'raw', 'response']

const editable = computed<boolean>(() => extractorEditable(props.extractor))

function change(edit: () => void): void {
  edit()
  emit('change')
}
</script>

<template>
  <div class="p-bextractor">
    <template v-if="editable">
      <div class="p-bextractor__options">
        <label class="p-bfield">
          <span>Name</span>
          <input class="is-mono" :value="text(extractor.name)" spellcheck="false" @input="change(() => setText(extractor, 'name', ($event.target as HTMLInputElement).value))" />
        </label>

        <label class="p-bfield">
          <span>In</span>
          <select :value="text(extractor.part) || 'body'" @change="change(() => setText(extractor, 'part', ($event.target as HTMLSelectElement).value))">
            <option v-for="part in PARTS" :key="part" :value="part">{{ part }}</option>
          </select>
        </label>

        <label class="p-bfield">
          <span>Group</span>
          <input class="is-mono" type="number" min="0" :value="text(extractor.group) || '0'" @input="change(() => setText(extractor, 'group', ($event.target as HTMLInputElement).value || '0'))" />
        </label>

        <button v-if="!readonly" type="button" class="p-bextractor__remove" aria-label="Remove extractor" @click="emit('remove')">
          <PIcon name="close" :size="12" />
        </button>
      </div>

      <PBuilderValues :values="texts(extractor.regex)" label="pattern" placeholder="token=([a-f0-9]+)" @change="(next) => change(() => setList(extractor, 'regex', next))" />
    </template>

    <template v-else>
      <span class="p-bextractor__kept">{{ text(extractor.type) || 'Extractor' }} · kept as written</span>
      <pre>{{ emitYaml(extractor).trimEnd() }}</pre>
    </template>
  </div>
</template>

<style scoped>
.p-bextractor {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-bextractor__options {
  display: grid;
  grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr) 90px 24px;
  align-items: end;
  gap: 12px;
}

.p-bextractor__remove {
  width: 24px;
  height: 32px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-bextractor__remove:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-bextractor__kept {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-bextractor pre {
  margin: 0;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  white-space: pre-wrap;
  color: var(--fg-subtle);
}
</style>
