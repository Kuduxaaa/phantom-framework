<script setup lang="ts">
/**
 * A block of prose that can be edited in place: shown as Markdown, it turns
 * into a textarea on "Edit" (or a double click). Ctrl/Cmd+Enter saves,
 * Escape cancels. The parent saves the value; this component only waits
 * for the returned promise so the editor stays open if saving fails.
 */

import { nextTick, ref } from 'vue'
import { t } from '@/i18n'
import PProseText from './PProseText.vue'

interface Props {
  value:       string | null
  empty:       string
  placeholder: string
  label:       string
  save:        (value: string | null) => Promise<boolean>
}

const props = defineProps<Props>()

const editing = ref<boolean>(false)
const draft = ref<string>('')
const saving = ref<boolean>(false)
const area = ref<HTMLTextAreaElement | null>(null)

function start(): void {
  draft.value = props.value ?? ''
  editing.value = true
  void nextTick(() => area.value?.focus())
}

async function commit(): Promise<void> {
  const next = draft.value.trim() ? draft.value : null

  if (next === props.value) {
    editing.value = false

    return
  }

  saving.value = true

  try {
    if (await props.save(next)) {
      editing.value = false
    }
  } finally {
    saving.value = false
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Escape') {
    event.stopPropagation()
    editing.value = false
  } else if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
    event.preventDefault()
    void commit()
  }
}
</script>

<template>
  <div class="p-prose" :class="{ 'is-editing': editing }">
    <template v-if="editing">
      <textarea
        ref="area"
        v-model="draft"
        :placeholder="placeholder"
        :aria-label="label"
        :disabled="saving"
        rows="6"
        @keydown="onKey"
      />
      <div class="p-prose__bar">
        <span>{{ t('shell.prose.hint') }}</span>
        <button type="button" :disabled="saving" @click="editing = false">{{ t('common.actions.cancel') }}</button>
        <button type="button" class="is-primary" :disabled="saving" @click="commit">{{ t('common.actions.save') }}</button>
      </div>
    </template>

    <template v-else>
      <PProseText v-if="value" :text="value" class="p-prose__text" @dblclick="start" />
      <p v-else class="p-prose__empty">{{ empty }}</p>
      <button type="button" class="p-prose__edit" @click="start">{{ value ? 'Edit' : 'Add' }}</button>
    </template>
  </div>
</template>

<style scoped>
.p-prose {
  position: relative;
}

.p-prose__text {
  margin: 0;
  padding-right: 48px;
  font-size: var(--t-base);
  line-height: 1.65;
  color: var(--fg-muted);
}

.p-prose__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-prose__edit {
  position: absolute;
  top: -2px;
  right: 0;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  opacity: 0;
  transition:
    opacity var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-prose:hover .p-prose__edit,
.p-prose__edit:focus-visible,
.p-prose__empty + .p-prose__edit {
  opacity: 1;
}

.p-prose__edit:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-prose textarea {
  width: 100%;
  min-height: 120px;
  padding: 10px 12px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  resize: vertical;
  background: var(--bg-sunken);
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
  font: inherit;
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg);
}

.p-prose__bar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
  margin-top: 8px;
}

.p-prose__bar span {
  margin-right: auto;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-prose__bar button {
  height: 28px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-prose__bar button:hover:not(:disabled) {
  background: var(--hover);
}

.p-prose__bar button.is-primary {
  color: var(--bg);
  background: var(--fg);
}
</style>
