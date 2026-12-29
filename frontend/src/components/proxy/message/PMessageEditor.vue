<script setup lang="ts">
/**
 * Raw message editor: a transparent textarea over the highlighted text,
 * bound with `v-model`.
 *
 * The highlighted layer scrolls with the textarea, and Tab inserts two
 * spaces instead of leaving the editor. `replaceSelection` lets the
 * selection menu put a payload in place of the selected text.
 */

import { ref } from 'vue'
import type { Token } from '@/utils/httpSyntax'
import { selectLine, selectWord } from '@/utils/textSelection'

interface Props {
  tokens: Token[]
  label:  string
  wrap:   boolean
}

defineProps<Props>()

const model = defineModel<string>({ required: true })

const highlight = ref<HTMLElement | null>(null)
const area = ref<HTMLTextAreaElement | null>(null)

/**
 * Put `text` in place of the selected text (kept while a menu has
 * focus) and select the inserted text.
 */
function replaceSelection(text: string): void {
  const input = area.value

  if (!input) {
    return
  }

  const { selectionStart, selectionEnd } = input
  model.value = `${model.value.slice(0, selectionStart)}${text}${model.value.slice(selectionEnd)}`

  requestAnimationFrame(() => {
    input.focus()
    input.setSelectionRange(selectionStart, selectionStart + text.length)
  })
}

defineExpose({ replaceSelection })

/**
 * Keep the highlighted layer under the textarea scrolled with it.
 */
function syncScroll(event: Event): void {
  const area = event.target as HTMLTextAreaElement

  if (highlight.value) {
    highlight.value.scrollTop = area.scrollTop
    highlight.value.scrollLeft = area.scrollLeft
  }
}

/**
 * Tab inserts two spaces instead of leaving the editor.
 */
function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Tab' || event.shiftKey) {
    return
  }

  event.preventDefault()

  const area = event.target as HTMLTextAreaElement
  const { selectionStart, selectionEnd } = area

  model.value = `${model.value.slice(0, selectionStart)}  ${model.value.slice(selectionEnd)}`

  requestAnimationFrame(() => area.setSelectionRange(selectionStart + 2, selectionStart + 2))
}
</script>

<template>
  <div class="p-message__editor" :class="{ 'is-wrapped': wrap }">
    <pre ref="highlight" class="p-message__code p-message__layer" aria-hidden="true"><span
      v-for="(token, index) in tokens"
      :key="index"
      :class="token.cls"
    >{{ token.text }}</span>{{ '\n' }}</pre>
    <textarea
      ref="area"
      v-model="model"
      class="p-message__code p-message__input"
      spellcheck="false"
      autocomplete="off"
      autocapitalize="off"
      :aria-label="label || 'Raw message'"
      @scroll="syncScroll"
      @keydown="onKeydown"
      @click="selectLine"
      @dblclick="selectWord"
    />
  </div>
</template>

<style scoped>
.p-message__editor {
  position: relative;
  flex: 1;
  min-height: 0;
}

.p-message__code {
  margin: 0;
  padding: 12px 14px 16px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
  color: var(--fg-muted);
  tab-size: 2;
  white-space: pre;
}

.is-wrapped .p-message__code {
  white-space: pre-wrap;
  word-break: break-all;
}

.p-message__layer,
.p-message__input {
  position: absolute;
  inset: 0;
  overflow: auto;
}

.p-message__layer {
  pointer-events: none;
}

.p-message__input {
  resize: none;
  border: 0;
  outline: none;
  background: transparent;
  color: transparent;
  caret-color: var(--fg);
}

.p-message__input::selection {
  color: transparent;
  background: var(--selection);
}

.p-message__layer::-webkit-scrollbar {
  display: none;
}
</style>
