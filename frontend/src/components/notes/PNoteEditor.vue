<script setup lang="ts">
/**
 * The open note: header, and the body in live, source or read
 * view. Live renders the Markdown as you type; source shows it raw; read
 * renders it safely, lets task items be ticked (saved like any edit) and
 * masks credentials until revealed for this note. Editing autosaves, and
 * Ctrl/Cmd+S saves at once from anywhere on the page. An agent's
 * highlight shows in every view (`useAgentMark`).
 */

import { computed, ref, watch } from 'vue'
import { useEventListener, useLocalStorage } from '@vueuse/core'
import type { Note, NoteLink } from '@/api/notesTypes'
import { useReadAgentMark } from '@/composables/useAgentMark'
import { useNoteAutosave } from '@/composables/useNoteAutosave'
import { useOpenObject } from '@/composables/useOpenObject'
import { isLinkKind } from '@/utils/notes/links'
import { parseMarkdown } from '@/utils/notes/markdown'
import type { NoteMode } from '@/utils/notes/objects'
import { toggleTask } from '@/utils/notes/tasks'
import { findSecrets } from '@/utils/secrets'
import PNoteHeader from './PNoteHeader.vue'
import PNoteMarkdown from './PNoteMarkdown.vue'
import PNoteRail from './PNoteRail.vue'
import PNoteLiveEditor from './PNoteLiveEditor.vue'
import { isKey } from '@/utils/keys'

interface Props {
  note: Note
}

const props = defineProps<Props>()

const MODES: NoteMode[] = ['live', 'source', 'read']

const stored = useLocalStorage<NoteMode>('phantom.notes.view', 'live')
const mode = computed<NoteMode>({
  get: () => (MODES.includes(stored.value) ? stored.value : 'live'),
  set: (value) => (stored.value = value),
})
const rail = useLocalStorage<boolean>('phantom.notes.panel', false)

const { title, body, state, conflict, save, saveNow, keepMine, loadTheirs } = useNoteAutosave()
const openObject = useOpenObject()

const reveal = ref<boolean>(false)
const reading = ref<HTMLElement | null>(null)

useReadAgentMark(reading, () => (mode.value === 'read' ? `note:${props.note.id}` : null), () => body.value)

const blocks = computed(() => parseMarkdown(body.value))
const links = computed(() => new Map<string, NoteLink>(props.note.links.map((link) => [`${link.kind}:${link.id}`, link])))
const secrets = computed<number>(() => findSecrets(body.value).length)

watch(() => props.note.id, () => (reveal.value = false))

function toggle(line: number): void {
  body.value = toggleTask(body.value, line)
}

function open(kind: string, id: number): void {
  if (isLinkKind(kind)) {
    openObject(kind, id)
  }
}

useEventListener(window, 'keydown', (event: KeyboardEvent) => {
  if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && isKey(event, 's')) {
    event.preventDefault()
    void saveNow()
  }
})
</script>

<template>
  <div class="p-note-editor" :class="{ 'has-rail': rail }">
    <article class="p-note-editor__page">
      <PNoteHeader v-model:title="title" v-model:mode="mode" v-model:rail="rail" :note="note" :body="body" :state="state" :flush="save" />

      <div v-if="conflict" class="p-note-editor__conflict" role="alert">
        <span>{{ conflict.actor === 'agent' ? 'An agent' : 'Someone' }} saved this note while you were editing. Your edits are not saved yet.</span>
        <button type="button" @click="keepMine">Keep mine</button>
        <button type="button" @click="loadTheirs">Load theirs</button>
      </div>

      <p v-if="secrets && mode === 'read'" class="p-note-editor__secrets">
        {{ secrets === 1 ? 'One credential is' : `${secrets} credentials are` }} hidden here.
        <button type="button" @click="reveal = !reveal">{{ reveal ? 'Hide again' : 'Show' }}</button>
      </p>

      <div class="p-note-editor__body" :class="`is-${mode}`">
        <PNoteLiveEditor v-if="mode !== 'read'" v-model="body" :note-id="note.id" :mode="mode === 'source' ? 'source' : 'live'" :links="note.links" @open="open" />

        <div v-else ref="reading" class="p-note-editor__preview" aria-label="Reading view">
          <PNoteMarkdown v-if="body.trim()" :blocks="blocks" :reveal="reveal" :links="links" @toggle="toggle" />
          <p v-else class="p-note-editor__empty">Nothing written yet.</p>
        </div>
      </div>

    </article>

    <PNoteRail v-if="rail" :note="note" :body="body" :flush="save" @close="rail = false" />
  </div>
</template>

<style scoped>
.p-note-editor {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
}

.p-note-editor.has-rail {
  grid-template-columns: minmax(0, 1fr) 300px;
}

.p-note-editor__page {
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 20px;
  padding: 0 48px;
  overscroll-behavior: contain;
}

.p-note-editor__page > * {
  width: 100%;
  max-width: 720px;
  margin: 0 auto;
}

.p-note-editor__body {
  padding-bottom: 96px;
}

.p-note-editor__preview {
  font-size: var(--t-read);
  line-height: 1.75;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-note-editor__empty {
  margin: 0;
  color: var(--fg-faint);
}

.p-note-editor__secrets {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-note-editor__conflict {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 12px;
  border: 1px solid var(--line-strong);
  border-radius: var(--r-2);
  background: var(--surface-2);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-note-editor__conflict span {
  flex: 1;
}

.p-note-editor__conflict button {
  font-weight: 500;
  color: var(--fg);
}

.p-note-editor__secrets button {
  font-weight: 500;
  color: var(--fg);
}

@media (max-width: 899.98px) {
  .p-note-editor.has-rail {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 639.98px) {
  .p-note-editor__page {
    padding-left: 14px;
    padding-right: 14px;
  }
}
</style>
