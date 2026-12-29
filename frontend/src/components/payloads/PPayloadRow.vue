<script setup lang="ts">
/**
 * One payload in the list: its line number, the value in mono (line
 * breaks and tabs made visible, surrounding spaces marked), size and
 * where it came from. Double-click edits it in place: Enter saves,
 * Shift+Enter adds a line, Escape cancels. `edit` is exposed for the
 * list's right-click menu.
 */

import { computed, nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { PayloadItem } from '@/api/payloadTypes'
import { SOURCE_LABELS } from '@/utils/payloads'

interface Props {
  item:     PayloadItem
  number:   number
  selected: boolean
  readonly: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ select: [event: MouseEvent]; save: [value: string] }>()

const editing = ref<boolean>(false)
const draft = ref<string>('')
const field = ref<HTMLTextAreaElement | null>(null)
const copied = ref<boolean>(false)

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(props.item.value)
    copied.value = true
    window.setTimeout(() => { copied.value = false }, 1200)
  } catch {
    copied.value = false
  }
}

const shown = computed<string>(() => props.item.value.replace(/\r?\n/g, '↵').replace(/\t/g, '⇥'))
const padded = computed<boolean>(() => /^\s|\s$/.test(props.item.value))

const sourceTitle = computed<string>(() => {
  const source = props.item.source

  if (source.kind === 'flow') {
    return `From flow #${source.flow_id}${source.part ? ` (${source.part.replace('_', ' ')})` : ''}`
  }

  return source.ref ? `${SOURCE_LABELS[source.kind]}: ${source.ref}` : SOURCE_LABELS[source.kind] ?? source.kind
})

async function edit(): Promise<void> {
  if (props.readonly) {
    return
  }

  draft.value = props.item.value
  editing.value = true
  await nextTick()
  field.value?.focus()
  field.value?.select()
}

function commit(): void {
  if (editing.value && draft.value !== props.item.value) {
    emit('save', draft.value)
  }

  editing.value = false
}

defineExpose({ edit })
</script>

<template>
  <div
    class="p-payrow"
    :class="{ 'is-selected': selected, 'is-editing': editing }"
    role="option"
    :aria-selected="selected"
    @click="emit('select', $event)"
    @dblclick="edit"
  >
    <span class="p-payrow__number">{{ number.toLocaleString() }}</span>

    <textarea
      v-if="editing"
      ref="field"
      v-model="draft"
      class="p-payrow__edit"
      rows="1"
      spellcheck="false"
      aria-label="Edit payload"
      @click.stop
      @keydown.enter.exact.prevent="commit"
      @keydown.esc.prevent="editing = false"
      @blur="commit"
    />

    <span v-else class="p-payrow__value" :class="{ 'is-padded': padded, 'is-empty': !item.value }">{{ item.value ? shown : 'empty' }}</span>

    <button v-if="!editing" type="button" class="p-payrow__copy" :class="{ 'is-done': copied }" :aria-label="`Copy value ${number}`" @click.stop="copy">
      <PIcon :name="copied ? 'check' : 'copy'" :size="12" />
    </button>

    <span class="p-payrow__size">{{ item.size.toLocaleString() }} B</span>
    <span v-if="item.source.kind !== 'manual'" class="p-payrow__source" :class="`is-${item.source.kind}`" :title="sourceTitle">{{ SOURCE_LABELS[item.source.kind] }}</span>
  </div>
</template>

<style scoped>
.p-payrow {
  display: flex;
  align-items: center;
  gap: 14px;
  height: 100%;
  padding: 0 16px 0 0;
  border-radius: var(--r-2);
  cursor: default;
  user-select: none;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-payrow:hover {
  background: var(--hover);
}

.p-payrow.is-selected {
  background: var(--active);
}

.p-payrow__number {
  flex-shrink: 0;
  width: 64px;
  text-align: right;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-payrow__value,
.p-payrow__edit {
  flex: 1;
  min-width: 0;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-payrow__value {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: pre;
}

.p-payrow__value.is-padded {
  text-decoration: underline dotted var(--fg-faint);
  text-underline-offset: 4px;
}

.p-payrow__value.is-empty {
  font-style: italic;
  color: var(--fg-faint);
}

.p-payrow__edit {
  height: 26px;
  padding: 4px 8px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  resize: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  white-space: pre;
}

.p-payrow:not(:hover, .is-selected) .p-payrow__source.is-import {
  opacity: 0;
}

.p-payrow__source {
  transition: opacity var(--dur-fast) var(--ease);
}

.p-payrow__copy {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  opacity: 0;
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease), opacity var(--dur-fast) var(--ease);
}

.p-payrow:hover .p-payrow__copy,
.p-payrow__copy.is-done {
  opacity: 1;
}

.p-payrow__copy:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-payrow__copy.is-done {
  color: var(--ok);
}

.p-payrow__size {
  flex-shrink: 0;
  width: 64px;
  text-align: right;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-payrow__source {
  flex-shrink: 0;
  width: 72px;
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-payrow__source.is-flow {
  color: var(--fg);
}

@media (max-width: 639.98px) {
  .p-payrow {
    gap: 8px;
    padding-right: 8px;
  }

  .p-payrow__number {
    width: 32px;
  }

  .p-payrow__copy {
    display: none;
  }
}
</style>
