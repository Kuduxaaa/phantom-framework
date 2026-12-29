<script setup lang="ts">
/**
 * The attack's request template: a transparent textarea over a layer
 * that highlights positions in the accent colour (markers and base
 * values). Typing `§` marks the selection as a position instead of
 * inserting the character; `mark()` does the same for the toolbar.
 * Read-only when the attack already ran.
 */

import { computed, nextTick, ref } from 'vue'
import { markSelection, scanTemplate } from '@/utils/intruder'
import { selectLine, selectWord } from '@/utils/textSelection'

interface Props {
  readonly?: boolean
}

withDefaults(defineProps<Props>(), {
  readonly: false,
})

const emit = defineEmits<{ refused: [message: string] }>()

const model = defineModel<string>({ required: true })

const area = ref<HTMLTextAreaElement | null>(null)
const layer = ref<HTMLElement | null>(null)

const segments = computed(() => scanTemplate(model.value).segments)

function syncScroll(): void {
  if (area.value && layer.value) {
    layer.value.scrollTop = area.value.scrollTop
    layer.value.scrollLeft = area.value.scrollLeft
  }
}

/**
 * Mark the current selection (or the caret, as an empty insertion point).
 */
async function mark(): Promise<void> {
  const element = area.value

  if (!element) {
    return
  }

  const result = markSelection(model.value, element.selectionStart, element.selectionEnd)

  if ('error' in result) {
    emit('refused', result.error)

    return
  }

  model.value = result.text
  await nextTick()
  element.focus()
  element.setSelectionRange(result.caret, result.caret)
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === '§') {
    event.preventDefault()
    void mark()
  } else if (event.key === 'Tab' && !event.shiftKey) {
    event.preventDefault()

    const element = event.target as HTMLTextAreaElement
    const { selectionStart, selectionEnd } = element

    model.value = `${model.value.slice(0, selectionStart)}  ${model.value.slice(selectionEnd)}`
    requestAnimationFrame(() => element.setSelectionRange(selectionStart + 2, selectionStart + 2))
  }
}

defineExpose({ mark })
</script>

<template>
  <div class="p-template" :class="{ 'is-readonly': readonly }">
    <pre ref="layer" class="p-template__code p-template__layer" aria-hidden="true"><span
      v-for="(segment, index) in segments"
      :key="index"
      :class="`is-${segment.kind}`"
    >{{ segment.text }}</span>{{ '\n' }}</pre>
    <textarea
      ref="area"
      v-model="model"
      class="p-template__code p-template__input"
      spellcheck="false"
      autocomplete="off"
      autocapitalize="off"
      aria-label="Request template"
      :readonly="readonly"
      @scroll="syncScroll"
      @keydown="onKeydown"
      @click="selectLine"
      @dblclick="selectWord"
    />
  </div>
</template>

<style scoped>
.p-template {
  position: relative;
  flex: 1;
  min-height: 240px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-template:focus-within:not(.is-readonly) {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-template__code {
  margin: 0;
  padding: 12px 14px 16px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
  color: var(--fg-muted);
  white-space: pre-wrap;
  word-break: break-all;
  tab-size: 2;
}

.p-template__layer,
.p-template__input {
  position: absolute;
  inset: 0;
  overflow: auto;
}

.p-template__layer {
  pointer-events: none;
}

.p-template__layer::-webkit-scrollbar {
  display: none;
}

.p-template__input {
  resize: none;
  border: 0;
  outline: none;
  background: transparent;
  color: transparent;
  caret-color: var(--fg);
}

.p-template__input::selection {
  color: transparent;
  background: var(--selection);
}

.is-marker {
  color: var(--accent);
  font-weight: 500;
}

.is-value {
  border-radius: var(--r-1);
  color: var(--fg);
  background: color-mix(in srgb, var(--accent) 22%, transparent);
}
</style>
