<script setup lang="ts">
/**
 * Floating toolbar over a text selection: bold, italic, strike, code and
 * link for the selected words; heading, quote, list and task for the
 * selected lines. Buttons act on mouse down so the selection stays.
 */

import type { EditorView } from '@codemirror/view'
import { setLinePrefix } from '@/utils/notes/live/commands'
import { wrapSelection } from '@/utils/notes/live/editor'

interface Props {
  view: EditorView
}

const props = defineProps<Props>()

const emit = defineEmits<{ link: [] }>()

interface Action {
  id:    string
  label: string
  text:  string
  run:   () => void
}

const INLINE: Action[] = [
  { id: 'bold',   label: 'Bold (Ctrl+B)',   text: 'B',  run: () => wrapSelection(props.view, '**') },
  { id: 'italic', label: 'Italic (Ctrl+I)', text: 'I',  run: () => wrapSelection(props.view, '*') },
  { id: 'strike', label: 'Strikethrough',   text: 'S',  run: () => wrapSelection(props.view, '~~') },
  { id: 'code',   label: 'Inline code',     text: '</>', run: () => wrapSelection(props.view, '`') },
  { id: 'link',   label: 'Link to an object ([[)', text: '[[ ]]', run: () => emit('link') },
]

const BLOCK: Action[] = [
  { id: 'h1',    label: 'Heading 1',     text: 'H1', run: () => setLinePrefix(props.view, '# ') },
  { id: 'h2',    label: 'Heading 2',     text: 'H2', run: () => setLinePrefix(props.view, '## ') },
  { id: 'quote', label: 'Quote',         text: '❝',  run: () => setLinePrefix(props.view, '> ') },
  { id: 'list',  label: 'Bulleted list', text: '•',  run: () => setLinePrefix(props.view, '- ') },
  { id: 'task',  label: 'Task list',     text: '☐',  run: () => setLinePrefix(props.view, '- [ ] ') },
]
</script>

<template>
  <div class="p-format" role="toolbar" aria-label="Format selection" @pointerdown.stop>
    <button v-for="action in INLINE" :key="action.id" type="button" :class="`is-${action.id}`" :title="action.label" :aria-label="action.label" @mousedown.prevent="action.run">
      {{ action.text }}
    </button>
    <span class="p-format__sep" aria-hidden="true" />
    <button v-for="action in BLOCK" :key="action.id" type="button" :title="action.label" :aria-label="action.label" @mousedown.prevent="action.run">
      {{ action.text }}
    </button>
  </div>
</template>

<style scoped>
.p-format {
  position: absolute;
  z-index: 21;
  display: flex;
  align-items: center;
  gap: 1px;
  padding: 3px;
  border-radius: var(--r-3);
  background: var(--floating);
  box-shadow: var(--shadow-floating), inset 0 0 0 1px var(--line);
  transform: translate(-50%, -100%);
  animation: p-format-in var(--dur-fast) var(--ease-out);
}

.p-format button {
  min-width: 28px;
  height: 28px;
  padding: 0 7px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-format button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-format .is-bold { font-weight: 500; }
.p-format .is-italic { font-style: italic; font-family: Georgia, serif; }
.p-format .is-strike { text-decoration: line-through; }
.p-format .is-code,
.p-format .is-link { font-family: var(--font-mono); font-size: var(--t-sm); }

.p-format__sep {
  width: 1px;
  height: 18px;
  margin: 0 3px;
  background: var(--line);
}

@keyframes p-format-in {
  from {
    opacity: 0;
    transform: translate(-50%, calc(-100% + 4px));
  }
}
</style>
