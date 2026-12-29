<script setup lang="ts">
/**
 * Top of the open note: the title written in place and, under it, when
 * it was edited, its tasks, its folder and its tags. Pin sits in the corner with ⋯:
 * reading view, Markdown source, links and history, its file in Files,
 * export, archive and delete (confirmed in place). Saving is only
 * mentioned while it runs or when it fails.
 */

import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import type { Note } from '@/api/notesTypes'
import type { SaveState } from '@/composables/useNoteAutosave'
import { useNotesStore } from '@/stores/notes'
import type { NoteMode } from '@/utils/notes/objects'
import { plainExcerpt } from '@/utils/notes/inline'
import { fmtRel } from '@/utils/time'
import { useUiStore } from '@/stores/ui'
import PNoteExport from './PNoteExport.vue'
import PNoteFolderPick from './PNoteFolderPick.vue'
import PNoteTags from './PNoteTags.vue'

interface Props {
  note:    Note
  state:   SaveState
  body:    string
  flush:   () => Promise<void>
}

const props = defineProps<Props>()

const title = defineModel<string>('title', { required: true })
const mode = defineModel<NoteMode>('mode', { required: true })
const rail = defineModel<boolean>('rail', { required: true })

const notes = useNotesStore()
const router = useRouter()
const ui = useUiStore()

const confirming = ref<boolean>(false)

/**
 * What the line under the title says: archived, when it was edited, its
 * tasks, and an agent's hand in it.
 */
const facts = computed<string[]>(() => {
  const { archived_at: archived, updated_at: updated, tasks_total: tasks, tasks_done: done, actor } = props.note
  const words = plainExcerpt(props.body).split(/\s+/).filter(Boolean).length

  return [
    archived ? 'Archived' : '',
    updated ? `${actor === 'agent' ? 'Written by an agent' : 'Edited'} ${fmtRel(new Date(updated))}` : '',
    tasks ? `${done} of ${tasks} done` : words ? `${words.toLocaleString()} ${words === 1 ? 'word' : 'words'}` : '',
  ].filter(Boolean)
})

watch(() => props.note.id, () => (confirming.value = false))

function pin(): void {
  notes.update(props.note.id, { pinned: !props.note.pinned }).catch(ui.fail)
}

/**
 * The note's Markdown file in Files, saved first so it shows this text.
 */
async function showFile(): Promise<void> {
  if (props.note.file_id) {
    await props.flush()
    await router.push({ path: '/files', query: { file: String(props.note.file_id) } })
  }
}

function stateLabel(): string {
  if (props.state === 'saving') return 'Saving…'
  if (props.state === 'error') return 'Not saved'
  if (props.state === 'conflict') return 'Changed elsewhere'
  return ''
}
</script>

<template>
  <header class="p-note-head">
    <div class="p-note-head__bar">
      <span class="p-note-head__state" :class="`is-${state}`" aria-live="polite">{{ stateLabel() }}</span>

      <template v-if="confirming">
        <span class="p-note-head__confirm">Delete this note and its earlier versions?</span>
        <button type="button" class="p-note-head__text" @click="confirming = false">Keep</button>
        <button type="button" class="p-note-head__danger" @click="notes.remove(note.id)">Delete</button>
      </template>

      <template v-else>
        <button v-if="mode !== 'live'" type="button" class="p-note-head__text" @click="mode = 'live'">Back to writing</button>

        <button type="button" class="p-note-head__icon" :class="{ 'is-on': note.pinned }" :aria-pressed="note.pinned" :aria-label="note.pinned ? 'Unpin' : 'Pin'" :title="note.pinned ? 'Unpin' : 'Pin'" @click="pin">
          <PIcon name="star" :size="15" />
        </button>

        <PMoreMenu label="Note actions">
          <DropdownMenuItem v-if="mode !== 'read'" @select="mode = 'read'"><PIcon name="eye" :size="14" />Reading view</DropdownMenuItem>
          <DropdownMenuItem v-if="mode !== 'source'" @select="mode = 'source'"><PIcon name="decoder" :size="14" />Markdown source</DropdownMenuItem>
          <DropdownMenuItem @select="rail = !rail"><PIcon name="inspector" :size="14" />{{ rail ? 'Hide links and history' : 'Links and history' }}</DropdownMenuItem>
          <DropdownMenuSeparator class="bg-hair" />
          <DropdownMenuItem v-if="note.file_id" @select="showFile"><PIcon name="folder" :size="14" />Show in Files</DropdownMenuItem>
          <PNoteExport :note="note" :flush="flush" />
          <DropdownMenuSeparator class="bg-hair" />
          <DropdownMenuItem @select="notes.setArchived(note.id, !note.archived_at)"><PIcon name="archive" :size="14" />{{ note.archived_at ? 'Restore' : 'Archive' }}</DropdownMenuItem>
          <DropdownMenuItem variant="destructive" @select="confirming = true"><PIcon name="trash" :size="14" />Delete…</DropdownMenuItem>
        </PMoreMenu>
      </template>
    </div>

    <input v-model="title" class="p-note-head__title" type="text" maxlength="200" placeholder="Untitled" aria-label="Title" spellcheck="true" />

    <div class="p-note-head__meta">
      <span v-for="fact in facts" :key="fact">{{ fact }}</span>
      <PNoteFolderPick :note="note" />
      <PNoteTags :note="note" />
    </div>
  </header>
</template>

<style scoped>
.p-note-head {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.p-note-head__bar {
  display: flex;
  align-items: center;
  gap: 4px;
  min-height: 56px;
  margin-right: -8px;
}

.p-note-head__state {
  margin-right: auto;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-note-head__state.is-error {
  color: var(--err);
}

.p-note-head__icon,
.p-note-head__text,
.p-note-head__danger {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-width: 32px;
  height: 32px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-note-head__icon:hover,
.p-note-head__text:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-note-head__icon.is-on {
  color: var(--fg);
}

.p-note-head__danger {
  color: var(--on-solid);
  background: var(--danger-solid);
}

.p-note-head__danger:hover {
  background: var(--danger-solid-hover);
}

.p-note-head__confirm {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-note-head__icon.is-on :deep(svg) {
  fill: currentColor;
}

.p-note-head__meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 14px;
  min-height: 24px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-note-head__title {
  width: 100%;
  padding: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-family: var(--font-display);
  font-size: var(--t-4xl);
  font-weight: 500;
  letter-spacing: -0.025em;
  line-height: 1.25;
  color: var(--fg);
}

.p-note-head__title::placeholder {
  color: var(--fg-faint);
}
</style>
