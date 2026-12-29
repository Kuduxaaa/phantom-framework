<script setup lang="ts">
/**
 * The autosaving Markdown note of a target or finding: grows with its
 * content up to a limit, shows the save state and, near the limit, the
 * character count.
 */

import { NOTE_LIMIT, type NoteState } from '@/composables/useNoteDraft'

interface Props {
  draft:    string
  state:    NoteState
  disabled: boolean
}

defineProps<Props>()

const emit = defineEmits<{ edit: [value: string] }>()

const STATE_LABEL = { idle: '', saving: 'Saving…', saved: 'Saved', error: 'Not saved' } as const

function onInput(event: Event): void {
  const area = event.target as HTMLTextAreaElement

  emit('edit', area.value)
  area.style.height = 'auto'
  area.style.height = `${Math.min(area.scrollHeight, 260)}px`
}
</script>

<template>
  <div class="p-objannot__note">
    <textarea
      :value="draft"
      :maxlength="NOTE_LIMIT"
      :disabled="disabled"
      rows="2"
      placeholder="Quick note: what you tried, what to check next"
      spellcheck="true"
      aria-label="Note"
      @input="onInput"
    />
    <div class="p-objannot__meta">
      <span :class="`is-${state}`">{{ STATE_LABEL[state] }}</span>
      <span v-if="draft.length > NOTE_LIMIT * 0.8">{{ draft.length.toLocaleString() }} / {{ NOTE_LIMIT.toLocaleString() }}</span>
    </div>
  </div>
</template>

<style scoped>
.p-objannot__note {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-objannot__note textarea {
  width: 100%;
  min-height: 60px;
  padding: 10px 12px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  resize: none;
  background: var(--bg-sunken);
  font-family: var(--font-sans);
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-objannot__note textarea:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-objannot__note textarea::placeholder {
  color: var(--fg-faint);
}

.p-objannot__meta {
  display: flex;
  justify-content: space-between;
  min-height: 14px;
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-objannot__meta .is-error {
  color: var(--err);
}
</style>
