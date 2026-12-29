<script setup lang="ts">
/**
 * Side panel of the open note: what this note links to (with missing
 * objects marked), the notes that link here when there are any, and its
 * revision history.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { Note } from '@/api/notesTypes'
import { useNotesStore } from '@/stores/notes'
import PNoteRefChip from './PNoteRefChip.vue'
import PNoteRevisions from './PNoteRevisions.vue'

interface Props {
  note:  Note
  body:  string
  flush: () => Promise<void>
}

defineProps<Props>()

const emit = defineEmits<{ close: [] }>()

const notes = useNotesStore()
</script>

<template>
  <aside class="p-note-rail" aria-label="Links and history">
    <button type="button" class="p-note-rail__close" aria-label="Close" @click="emit('close')"><PIcon name="close" :size="14" /></button>

    <section v-if="note.backlinks.length">
      <h2>Linked from</h2>
      <ul>
        <li v-for="ref in note.backlinks" :key="ref.id">
          <button type="button" class="p-note-rail__note" @click="notes.open(ref.id)">
            {{ ref.title }}<span v-if="ref.archived_at"> · archived</span>
          </button>
        </li>
      </ul>
    </section>

    <section>
      <h2>Links</h2>
      <p v-if="!note.links.length" class="p-note-rail__empty">Type [[ in the note to link a request, finding, target or note.</p>
      <ul v-else class="p-note-rail__links">
        <li v-for="link in note.links" :key="`${link.kind}:${link.id}`">
          <PNoteRefChip :kind="link.kind" :id="link.id" :alias="link.alias" :link="link" />
        </li>
      </ul>
    </section>

    <PNoteRevisions :note="note" :body="body" :flush="flush" />

  </aside>
</template>

<style scoped>
.p-note-rail {
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 24px;
  position: relative;
  padding: 20px 20px 40px;
  box-shadow: inset 1px 0 0 var(--line-soft);
}

.p-note-rail__close {
  position: absolute;
  top: 12px;
  right: 12px;
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-note-rail__close:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-note-rail :deep(h2) {
  margin: 0 0 10px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-note-rail ul {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-note-rail__links {
  align-items: flex-start;
}

.p-note-rail__empty {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-note-rail__note {
  width: 100%;
  padding: 6px 8px;
  border-radius: var(--r-2);
  text-align: left;
  font-size: var(--t-base);
  color: var(--fg-muted);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-note-rail__note:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-note-rail__note span {
  color: var(--fg-faint);
}
</style>
