<script setup lang="ts">
/**
 * Revision history of a note. Opening a revision shows how it differs
 * from the current text, line by line; Restore makes it the note again
 * (recorded as a new revision). Pending edits are saved first by the
 * editor, so a restore never discards typing.
 */

import { computed, ref, watch } from 'vue'
import { notesApi } from '@/api/resources'
import type { Note, NoteRevision, NoteRevisionSummary } from '@/api/notesTypes'
import { useNotesStore } from '@/stores/notes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { diffLines } from '@/utils/diff'
import { revisionDiff } from '@/utils/notes/objects'
import { maskText } from '@/utils/secrets'
import { fmtRel } from '@/utils/time'

interface Props {
  note:  Note
  body:  string
  flush: () => Promise<void>
}

const props = defineProps<Props>()

const notes = useNotesStore()
const vaults = useVaultsStore()
const ui = useUiStore()

const revisions = ref<NoteRevisionSummary[]>([])
const opened = ref<NoteRevision | null>(null)
const restoring = ref<boolean>(false)

const summary = computed(() => (opened.value ? revisionDiff(opened.value.body, props.body) : null))
const rows = computed(() => (opened.value ? diffLines(opened.value.body, props.body).rows.filter((row) => row.kind !== 'same').slice(0, 40) : []))

async function load(): Promise<void> {
  if (vaults.activeId !== null) {
    revisions.value = await notesApi.revisions(vaults.activeId, props.note.id).catch(() => [])
  }
}

async function open(id: number): Promise<void> {
  if (opened.value?.id === id) {
    opened.value = null

    return
  }

  try {
    opened.value = await notesApi.revision(vaults.activeId!, props.note.id, id)
  } catch (error) {
    ui.fail(error)
  }
}

async function restore(): Promise<void> {
  if (!opened.value) {
    return
  }

  restoring.value = true

  try {
    await props.flush()

    const note = await notesApi.restoreRevision(vaults.activeId!, props.note.id, opened.value.id)

    notes.upsert(note)
    notes.active = note
    opened.value = null
    ui.notify('Revision restored')
  } catch (error) {
    ui.fail(error)
  } finally {
    restoring.value = false
  }
}

watch(() => [props.note.id, props.note.revision_count], () => void load(), { immediate: true })
watch(() => props.note.id, () => (opened.value = null))
</script>

<template>
  <section class="p-note-revs">
    <h2>History · {{ revisions.length }}</h2>

    <ul>
      <li v-for="revision in revisions" :key="revision.id">
        <button type="button" class="p-note-revs__row" :class="{ 'is-open': opened?.id === revision.id }" :aria-expanded="opened?.id === revision.id" @click="open(revision.id)">
          <span>{{ fmtRel(new Date(revision.updated_at)) }}</span>
          <span class="p-note-revs__meta">{{ revision.actor === 'agent' ? 'agent · ' : '' }}{{ revision.size.toLocaleString() }} B</span>
        </button>

        <div v-if="opened?.id === revision.id && summary" class="p-note-revs__detail">
          <p v-if="summary.same">Same as the current text.</p>
          <template v-else>
            <p>{{ summary.removed }} lines differ from now · {{ summary.added }} added since</p>
            <pre class="p-note-revs__diff"><span v-for="(row, index) in rows" :key="index" :class="`is-${row.kind}`">{{ row.left !== null ? `- ${maskText(row.left)}\n` : '' }}{{ row.right !== null ? `+ ${maskText(row.right)}\n` : '' }}</span></pre>
            <button type="button" class="p-note-revs__restore" :disabled="restoring" @click="restore">Restore this version</button>
          </template>
        </div>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.p-note-revs ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-note-revs__row {
  display: flex;
  justify-content: space-between;
  width: 100%;
  padding: 6px 8px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-note-revs__row:hover,
.p-note-revs__row.is-open {
  color: var(--fg);
  background: var(--hover);
}

.p-note-revs__meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-note-revs__detail {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 8px;
  font-size: 12px;
  color: var(--fg-subtle);
}

.p-note-revs__detail p {
  margin: 0;
}

.p-note-revs__diff {
  max-height: 220px;
  overflow: auto;
  margin: 0;
  padding: 8px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-word;
}

.p-note-revs__diff .is-removed { color: var(--err); }
.p-note-revs__diff .is-added { color: var(--ok); }
.p-note-revs__diff .is-changed { color: var(--fg-muted); }

.p-note-revs__restore {
  align-self: flex-start;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: 12px;
  font-weight: 500;
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-note-revs__restore:hover:not(:disabled) {
  background: var(--hover);
}
</style>
