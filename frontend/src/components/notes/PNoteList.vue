<script setup lang="ts">
/**
 * The notes matching the search and filters: the pinned ones, then the
 * rest by when they were edited. Up and down arrows move between notes
 * (Home and End jump), Enter opens; each row has its menu, rename and
 * delete in place. While a search runs the previous results stay, so the
 * list never flashes empty; an empty result says why and how to undo it.
 */

import { computed, nextTick, ref } from 'vue'
import type { NoteSummary } from '@/api/notesTypes'
import { useNoteListView } from '@/composables/useNoteListView'
import { useNotesStore } from '@/stores/notes'
import { ageGroups } from '@/utils/notes/listView'
import PNoteRow from './PNoteRow.vue'

const notes = useNotesStore()
const { groups, ordered, sort, activeFilters, clearFilters } = useNoteListView()

const list = ref<HTMLElement | null>(null)
const renaming = ref<number | null>(null)
const confirming = ref<number | null>(null)

const query = computed<string>(() => notes.filter.search.trim())
/**
 * Pinned notes, then the rest by when they were edited; one plain list
 * while searching, in the archive or in another order.
 */
const sections = computed(() => {
  const { pinned, rest } = groups.value
  const flat = Boolean(query.value) || notes.filter.archived || sort.value !== 'updated'
  const others = flat ? [{ label: notes.filter.archived ? 'Archived' : pinned.length ? 'Notes' : '', items: rest }] : ageGroups(rest)

  return [{ label: 'Pinned', items: pinned }, ...others].filter((section) => section.items.length)
})

function rows(): HTMLElement[] {
  return [...(list.value?.querySelectorAll<HTMLElement>('[data-note-row]') ?? [])]
}

function focusAt(index: number): void {
  const all = rows()

  all[Math.max(0, Math.min(index, all.length - 1))]?.focus()
}

/**
 * Arrow-key movement between rows.
 */
function onKey(event: KeyboardEvent): void {
  const all = rows()
  const at = all.indexOf(document.activeElement as HTMLElement)

  if (at < 0) {
    return
  }

  const moves: Record<string, number> = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: all.length - 1 }

  if (event.key in moves) {
    event.preventDefault()
    focusAt(moves[event.key]!)
  }
}

async function rename(note: NoteSummary, title: string): Promise<void> {
  await notes.change(note.id, { title }, 'Renamed')
}

async function remove(note: NoteSummary): Promise<void> {
  const at = ordered.value.findIndex((item) => item.id === note.id)

  confirming.value = null
  await notes.remove(note.id)
  await nextTick()
  focusAt(at)
}

function clearSearch(): void {
  notes.filter.search = ''
}

defineExpose({ focusFirst: () => focusAt(0) })
</script>

<template>
  <section ref="list" class="p-note-list" aria-label="Notes" @keydown="onKey">
    <div v-if="notes.loading && !notes.notes.length" class="p-note-list__loading" role="status" aria-busy="true" aria-label="Loading">
      <span v-for="index in 4" :key="index" class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="notes.error" class="p-note-list__empty is-error">{{ notes.error }}</p>

    <div v-else-if="!ordered.length && !notes.loading" class="p-note-list__empty">
      <template v-if="query">
        <span>No note matches “{{ query }}”.</span>
        <button type="button" @click="clearSearch">Clear search</button>
      </template>
      <template v-else-if="activeFilters">
        <span>No notes match these filters.</span>
        <button type="button" @click="clearFilters">Clear filters</button>
      </template>
      <span v-else>{{ notes.filter.archived ? 'Nothing archived.' : 'No notes here yet.' }}</span>
    </div>

    <template v-for="section in sections" :key="section.label">
      <div v-if="section.label" class="p-note-list__head">
        {{ section.label }}
      </div>

      <TransitionGroup tag="div" name="p-note-list-row" class="p-note-list__rows">
        <div v-for="note in section.items" :key="note.id" class="p-note-list__item">
          <PNoteRow
            :note="note"
            :active="notes.active?.id === note.id"
            :query="query"
            :renaming="renaming === note.id"
            :confirming="confirming === note.id"
            @open="notes.open(note.id)"
            @rename="(start) => (renaming = start ? note.id : null)"
            @title="(title) => rename(note, title)"
            @confirm="(start) => (confirming = start ? note.id : null)"
            @remove="remove(note)"
          />
        </div>
      </TransitionGroup>
    </template>

    <button v-if="notes.cursor" type="button" class="p-note-list__more" @click="notes.load(true)">Load more</button>
  </section>
</template>

<style scoped>
.p-note-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-note-list__rows {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-note-list__head {
  padding: 18px 10px 6px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-note-list__loading {
  display: grid;
  gap: 8px;
  padding: 8px 4px;
}

.p-note-list__loading span {
  height: 54px;
  border-radius: var(--r-2);
}

.p-note-list__empty {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  margin: 0;
  padding: 14px 10px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-note-list__empty.is-error {
  color: var(--err);
}

.p-note-list__empty button,
.p-note-list__more {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-note-list__empty button:hover,
.p-note-list__more:hover {
  color: var(--fg);
}

.p-note-list__more {
  align-self: center;
  margin-top: 6px;
  padding: 4px 10px;
  border-radius: var(--r-1);
}

.p-note-list-row-enter-active,
.p-note-list-row-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-note-list-row-leave-active {
  position: absolute;
  width: 100%;
}

.p-note-list-row-move {
  transition: transform var(--dur-slow) var(--ease-out);
}

.p-note-list-row-enter-from,
.p-note-list-row-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
</style>
