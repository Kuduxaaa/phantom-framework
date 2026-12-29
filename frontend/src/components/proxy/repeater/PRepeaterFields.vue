<script setup lang="ts">
/**
 * Fields view of the Repeater request: the method and path, the query
 * parameters and the headers as editable rows, written back into the
 * raw request on every change (`utils/requestFields`). The body is not
 * shown and never changed here. Unedited parameters keep their exact
 * text; an edit that would break the request (a line break in a value,
 * an invalid header name) is shown and not written. A raw request that
 * cannot be read as fields says why; the Raw view still edits it.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { fieldsProblem, readFields, writeFields, type RequestFields } from '@/utils/requestFields'

const raw = defineModel<string>({ required: true })

const draft = ref<RequestFields | null>(null)
const readError = ref<string | null>(null)
const problem = ref<string | null>(null)

let written = ''

function load(text: string): void {
  if (text === written && draft.value) {
    return
  }

  const result = readFields(text)

  draft.value = result.fields
  readError.value = result.error
  problem.value = null
}

watch(raw, load, { immediate: true })

function commit(): void {
  if (!draft.value) {
    return
  }

  problem.value = fieldsProblem(draft.value)

  if (problem.value) {
    return
  }

  written = writeFields(raw.value, draft.value)
  raw.value = written
}

const bodyNote = computed<string>(() => {
  const end = raw.value.search(/\r?\n\r?\n/)
  const body = end === -1 ? '' : raw.value.slice(end).replace(/^\r?\n\r?\n/, '')

  return body ? 'The body is edited in the Raw view' : 'No body'
})

function addQuery(): void {
  draft.value?.query.push({ name: '', value: '' })
}

function addHeader(): void {
  draft.value?.headers.push(['', ''])
}

function removeQuery(index: number): void {
  draft.value?.query.splice(index, 1)
  commit()
}

function removeHeader(index: number): void {
  draft.value?.headers.splice(index, 1)
  commit()
}
</script>

<template>
  <div class="p-rq-fields">
    <p v-if="readError" class="p-rq-fields__error" role="alert">{{ readError }}. Edit it in the Raw view.</p>

    <template v-else-if="draft">
      <div class="p-rq-fields__line">
        <input v-model="draft.method" class="is-method" spellcheck="false" aria-label="Method" @change="commit" />
        <input v-model="draft.path" class="is-path" spellcheck="false" aria-label="Path" @change="commit" />
        <span class="p-rq-fields__version">{{ draft.version }}</span>
      </div>

      <section>
        <h3>Query parameters <button type="button" class="p-rq-fields__add" @click="addQuery"><PIcon name="plus" :size="12" /> Add</button></h3>
        <div v-for="(field, index) in draft.query" :key="`q${index}`" class="p-rq-fields__row">
          <input v-model="field.name" spellcheck="false" placeholder="name" :aria-label="`Parameter ${index + 1} name`" @change="commit" />
          <input v-model="field.value" spellcheck="false" placeholder="value" :aria-label="`Parameter ${index + 1} value`" @change="commit" />
          <button type="button" class="p-rq-fields__remove" :aria-label="`Remove parameter ${field.name || index + 1}`" @click="removeQuery(index)"><PIcon name="close" :size="12" /></button>
        </div>
        <p v-if="!draft.query.length" class="p-rq-fields__empty">No query string</p>
      </section>

      <section>
        <h3>Headers <button type="button" class="p-rq-fields__add" @click="addHeader"><PIcon name="plus" :size="12" /> Add</button></h3>
        <div v-for="(header, index) in draft.headers" :key="`h${index}`" class="p-rq-fields__row">
          <input v-model="header[0]" spellcheck="false" placeholder="Name" :aria-label="`Header ${index + 1} name`" @change="commit" />
          <input v-model="header[1]" spellcheck="false" placeholder="value" :aria-label="`Header ${index + 1} value`" @change="commit" />
          <button type="button" class="p-rq-fields__remove" :aria-label="`Remove header ${header[0] || index + 1}`" @click="removeHeader(index)"><PIcon name="close" :size="12" /></button>
        </div>
      </section>

      <p v-if="problem" class="p-rq-fields__error" role="alert">{{ problem }}. Not written to the request.</p>
      <p class="p-rq-fields__empty">{{ bodyNote }}</p>
    </template>
  </div>
</template>

<style scoped>
.p-rq-fields {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 16px;
  min-height: 0;
  padding: 12px 14px;
  overflow: auto;
}

.p-rq-fields h3 {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin: 0 0 6px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-rq-fields__line,
.p-rq-fields__row {
  display: grid;
  gap: 6px;
  align-items: center;
}

.p-rq-fields__line {
  grid-template-columns: 90px minmax(0, 1fr) auto;
}

.p-rq-fields__row {
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) 26px;
  margin-bottom: 4px;
}

.p-rq-fields input {
  min-width: 0;
  height: 28px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-rq-fields input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-rq-fields input.is-method {
  font-weight: 500;
}

.p-rq-fields__version {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-rq-fields__add,
.p-rq-fields__remove {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  border: 0;
  border-radius: var(--r-1);
  background: transparent;
  font-size: var(--t-xs);
  letter-spacing: 0;
  text-transform: none;
  color: var(--fg-muted);
  cursor: pointer;
}

.p-rq-fields__add {
  padding: 2px 6px;
}

.p-rq-fields__remove {
  justify-content: center;
  width: 26px;
  height: 26px;
  color: var(--fg-faint);
}

.p-rq-fields__add:hover,
.p-rq-fields__remove:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-rq-fields__empty {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-rq-fields__error {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}
</style>
