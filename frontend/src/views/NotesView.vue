<script setup lang="ts">
/**
 * Notes: the workspace's research notebook. Markdown notes in folders, with
 * the workspace's tags, references to any research object and backlinks,
 * autosaved revisions and portable export. The page opens on the note
 * edited last; the start page shows while there is none. `?note=` opens a note and
 * `?view=graph` shows the graph of notes and what they reference.
 */

import { computed, nextTick, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PNoteEditor from '@/components/notes/PNoteEditor.vue'
import PNoteGraph from '@/components/notes/PNoteGraph.vue'
import PNotesSidebar from '@/components/notes/PNotesSidebar.vue'
import type { NoteTemplate } from '@/api/notesTypes'
import { useContextPart } from '@/composables/useWorkspaceContext'
import { outline, titledItem } from '@/utils/agent/contextParts'
import { maskText } from '@/utils/secrets'
import { useAnnotationsStore } from '@/stores/annotations'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useNotesStore } from '@/stores/notes'
import { useWorkspaceStore } from '@/stores/workspace'

const route = useRoute()
const router = useRouter()
const notes = useNotesStore()
const folders = useNoteFoldersStore()
const annotations = useAnnotationsStore()
const workspace = useWorkspaceStore()

function openFromRoute(): void {
  const id = Number(route.query.note)

  if (Number.isInteger(id) && id > 0 && workspace.ready && notes.active?.id !== id) {
    void notes.open(id)
  }
}

/**
 * Continue where the user left off: the note edited last, once the list
 * is there, unless something is open or asked for.
 */
const stopResume = watch(() => notes.notes, (list) => {
  if (!list.length) {
    return
  }

  const last = [...list].sort((a, b) => (b.updated_at ?? '').localeCompare(a.updated_at ?? ''))[0]

  if (last && !notes.active && !route.query.note && !graph.value) {
    void notes.open(last.id)
  }

  void nextTick(() => stopResume())
})

const graph = computed<boolean>(() => route.query.view === 'graph')

useContextPart('notes', () => {
  const note = notes.active

  return {
    page:    graph.value ? 'notes/graph' : 'notes',
    open:    note ? [{ kind: 'note', id: note.id }] : [],
    visible: { items: notes.notes.slice(0, 50).map((item) => titledItem('note', item.id, item.title)), total: notes.notes.length },
    state:   note ? { title: maskText(note.title), outline: outline(note.body) } : {},
  }
})

function closeGraph(): void {
  const { view: _view, ...query } = route.query

  void router.replace({ query })
}

function start(template: NoteTemplate | null): void {
  void notes.create(template ? { template: template.name } : { title: 'Untitled' })
}

onMounted(() => {
  void notes.load()
  void notes.loadTemplates()
  void folders.load()

  if (!annotations.tags.length) {
    void annotations.load()
  }

  openFromRoute()
})

watch([() => route.query.note, () => workspace.ready], openFromRoute)
watch(() => notes.active?.id, (id, before) => graph.value && id !== before && id !== undefined && closeGraph())
</script>

<template>
  <PNotesSidebar />

  <PMainPanel>
    <PNoteGraph v-if="graph" @close="closeGraph" />

    <PNoteEditor v-else-if="notes.active" :key="notes.active.id" :note="notes.active" />

    <div v-else class="p-notes-empty">
      <h1>Notes</h1>
      <p>Write down what you try and what you notice. Type <code>[[</code> to link a request, a finding or a target.</p>

      <div class="p-notes-empty__grid">
        <button type="button" class="p-notes-empty__card" @click="start(null)">
          <strong>Blank note</strong>
          <span>Start from an empty page.</span>
        </button>
        <button v-for="template in notes.templates" :key="template.name" type="button" class="p-notes-empty__card" @click="start(template)">
          <strong>{{ template.title.replace(" {date}", "") }}</strong>
          <span>{{ template.description }}</span>
        </button>
      </div>
    </div>
  </PMainPanel>
</template>

<style scoped>
.p-notes-empty {
  flex: 1;
  min-height: 0;
  overflow: auto;
  width: 100%;
  max-width: calc(var(--page-text) + 2 * var(--page-x));
  padding: var(--page-top) var(--page-x);
  animation: p-notes-in var(--dur-slow) var(--ease-out);
}

.p-notes-empty h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
}

.p-notes-empty p {
  margin: 10px 0 0;
  max-width: 560px;
  font-size: var(--t-md);
  line-height: 1.65;
  color: var(--fg-subtle);
}

.p-notes-empty code {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-notes-empty__grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 2px;
  margin: 24px -14px 0;
}

.p-notes-empty__card {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  text-align: left;
  transition:
    background-color var(--dur-fast) var(--ease),
    box-shadow var(--dur-fast) var(--ease);
}

.p-notes-empty__card:hover {
  background: var(--hover);
}

.p-notes-empty__card strong {
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-notes-empty__card span {
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
}

@keyframes p-notes-in {
  from {
    opacity: 0;
    transform: translateY(6px);
  }
}

@media (max-width: 639.98px) {
  .p-notes-empty {
    padding-left: 14px;
    padding-right: 14px;
  }
}
</style>
