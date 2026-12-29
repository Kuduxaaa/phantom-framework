<script setup lang="ts">
/**
 * Notes that mention a research object (its backlinks), shown on the
 * object's own page, with "New note about this", which opens a note that
 * already links to it. Follows note changes live. `compact` (narrow
 * panels) shows nothing while no note mentions the object; `create` is
 * exposed for a menu that offers the note instead.
 */

import { onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import { realtime } from '@/api/realtime'
import { notesApi } from '@/api/resources'
import type { NoteLinkKind, NoteSummary } from '@/api/notesTypes'
import { useNotesStore } from '@/stores/notes'
import { useWorkspaceStore } from '@/stores/workspace'
import { formatRef } from '@/utils/notes/links'
import { plainExcerpt } from '@/utils/notes/inline'
import { maskText } from '@/utils/secrets'

interface Props {
  kind:     NoteLinkKind
  id:       number
  label?:   string
  compact?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  label:   '',
  compact: false,
})

const router = useRouter()
const notes = useNotesStore()
const workspace = useWorkspaceStore()

const items = ref<NoteSummary[]>([])
const loaded = ref<boolean>(false)

let timer: number | undefined

async function load(): Promise<void> {
  if (!workspace.ready) {
    return
  }

  try {
    items.value = (await notesApi.backlinks(props.kind, props.id)).notes
  } catch {
    items.value = []
  } finally {
    loaded.value = true
  }
}

function later(): void {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => void load(), 400)
}

function open(id: number): void {
  void router.push({ path: '/notes', query: { note: String(id) } })
}

async function create(): Promise<void> {
  const title = props.label ? `Notes on ${props.label}`.slice(0, 200) : 'Untitled'
  const note = await notes.create({ title, body: `${formatRef(props.kind, props.id)}\n\n`, folder_id: null })

  if (note) {
    open(note.id)
  }
}

const stopUpdated = realtime.on('note.updated', later)
const stopDeleted = realtime.on('note.deleted', later)

watch(() => [props.kind, props.id, workspace.ready], () => void load(), { immediate: true })

defineExpose({ create })

onBeforeUnmount(() => {
  stopUpdated()
  stopDeleted()
  window.clearTimeout(timer)
})
</script>

<template>
  <section v-if="!compact || items.length" class="p-object-notes" :class="{ 'is-compact': compact }" aria-label="Notes">
    <header>
      <span>Notes</span>
      <button type="button" @click="create"><PIcon name="plus" :size="13" /> New note</button>
    </header>

    <p v-if="loaded && !items.length" class="p-object-notes__empty">No note mentions this yet.</p>

    <ul v-else>
      <li v-for="note in items" :key="note.id">
        <button type="button" @click="open(note.id)">
          <strong>{{ maskText(note.title) }}</strong>
          <span>{{ maskText(plainExcerpt(note.excerpt)) }}</span>
        </button>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.p-object-notes.is-compact {
  padding: 0 4px;
}

.p-object-notes header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-object-notes header button {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  letter-spacing: 0;
  text-transform: none;
  color: var(--fg-subtle);
}

.p-object-notes header button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-object-notes__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-object-notes ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-object-notes li button {
  display: flex;
  flex-direction: column;
  gap: 2px;
  width: 100%;
  padding: 7px 8px;
  border-radius: var(--r-2);
  text-align: left;
}

.p-object-notes li button:hover {
  background: var(--hover);
}

.p-object-notes strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-object-notes li span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
