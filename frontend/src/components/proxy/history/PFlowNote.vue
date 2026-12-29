<script setup lang="ts">
/**
 * The autosaving Markdown note of a captured request: grows with its
 * content, shows the save state and, near the limit, the character
 * count. Leaving it empty asks the parent to fold it away; `focus()` is
 * exposed for the "Note…" menu item and the note button.
 */

import { ref } from 'vue'
import { NOTE_LIMIT, type NoteState } from '@/composables/useNoteDraft'

interface Props {
  draft: string
  state: NoteState
}

defineProps<Props>()

const emit = defineEmits<{
  edit:  [value: string]
  leave: []
}>()

const STATE_LABEL = { idle: '', saving: 'Saving…', saved: 'Saved', error: 'Not saved' } as const

const field = ref<HTMLTextAreaElement | null>(null)

function grow(event: Event): void {
  const target = event.target as HTMLTextAreaElement

  emit('edit', target.value)
  target.style.height = 'auto'
  target.style.height = `${Math.min(target.scrollHeight, 220)}px`
}

defineExpose({ focus: () => field.value?.focus() })
</script>

<template>
  <div class="p-annot__note">
    <textarea
      ref="field"
      :value="draft"
      :maxlength="NOTE_LIMIT"
      rows="2"
      placeholder="What is interesting here? Markdown is fine."
      spellcheck="true"
      aria-label="Note"
      @input="grow"
      @blur="!draft && emit('leave')"
    />
    <div class="p-annot__meta">
      <span :class="`is-${state}`">{{ STATE_LABEL[state] }}</span>
      <span v-if="draft.length > NOTE_LIMIT * 0.8">{{ draft.length.toLocaleString() }} / {{ NOTE_LIMIT.toLocaleString() }}</span>
    </div>
  </div>
</template>

<style scoped>
.p-annot__note {
  display: flex;
  flex-direction: column;
  gap: 4px;
  animation: p-annot-in var(--dur) var(--ease-out);
}

.p-annot__note textarea {
  width: 100%;
  min-height: 52px;
  padding: 9px 11px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  resize: none;
  background: var(--bg-sunken);
  font-family: var(--font-sans);
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-annot__note textarea:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-annot__note textarea::placeholder {
  color: var(--fg-faint);
}

.p-annot__meta {
  display: flex;
  justify-content: space-between;
  min-height: 14px;
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-annot__meta .is-error {
  color: var(--err);
}

@keyframes p-annot-in {
  from {
    opacity: 0;
    transform: translateY(-4px);
  }
}
</style>
