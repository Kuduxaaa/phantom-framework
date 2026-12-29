<script setup lang="ts">
/**
 * A fenced code block in the reading view: the language name, a copy
 * button and the code highlighted in the app's palette. Credentials are
 * masked over the highlighted text unless the note is revealed; copy
 * copies what is shown.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useUiStore } from '@/stores/ui'
import { findLanguage, highlightPieces } from '@/utils/notes/live/highlight'
import { maskPieces, type TextPiece } from '@/utils/secrets'

interface Props {
  code:   string
  lang:   string
  reveal: boolean
}

const props = defineProps<Props>()

const ui = useUiStore()

const raw = ref<TextPiece[]>([{ text: props.code, cls: '' }])

const label = computed<string>(() => findLanguage(props.lang)?.name ?? (props.lang || 'Text'))
const pieces = computed<TextPiece[]>(() => (props.reveal ? raw.value : maskPieces(raw.value).pieces))

watch(() => [props.code, props.lang] as const, async ([code, lang]) => {
  raw.value = [{ text: code, cls: '' }]

  try {
    const next = await highlightPieces(code, lang)

    if (code === props.code && lang === props.lang) {
      raw.value = next
    }
  } catch {
    raw.value = [{ text: code, cls: '' }]
  }
}, { immediate: true })

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(pieces.value.map((piece) => piece.text).join(''))
    ui.notify('Code copied')
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <figure class="p-code">
    <figcaption>
      <span>{{ label }}</span>
      <button type="button" aria-label="Copy code" @click="copy">
        <PIcon name="copy" :size="12" />
        Copy
      </button>
    </figcaption>
    <pre><code><span v-for="(piece, index) in pieces" :key="index" :class="piece.cls">{{ piece.text }}</span></code></pre>
  </figure>
</template>

<style scoped>
.p-code {
  margin: 0.9em 0;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-code figcaption {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 30px;
  padding: 0 6px 0 14px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-code button {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  opacity: 0;
  transition:
    opacity var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-code:hover button,
.p-code button:focus-visible {
  opacity: 1;
}

.p-code button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-code pre {
  margin: 0;
  padding: 12px 14px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.86em;
  line-height: 1.6;
  color: var(--fg-muted);
}
</style>
