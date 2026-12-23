<script setup lang="ts">
/**
 * The active filters of the notes list, each a chip that removes it.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useNoteListView } from '@/composables/useNoteListView'
import { useAnnotationsStore } from '@/stores/annotations'
import { useNotesStore } from '@/stores/notes'
import { NOTE_TEMPLATES } from '@/utils/notes/listView'
import { tagHex } from '@/utils/tagColors'

const notes = useNotesStore()
const annotations = useAnnotationsStore()
const { activeFilters, clearFilters } = useNoteListView()

const chosenTags = computed(() => notes.filter.tags.map((id) => annotations.tagById.get(id)).filter((tag) => tag !== undefined))
const templateLabel = computed<string | null>(() => NOTE_TEMPLATES.find((item) => item.value === notes.filter.template)?.label ?? null)

function toggleTag(id: number, on: boolean): void {
  notes.filter.tags = on ? [...notes.filter.tags, id] : notes.filter.tags.filter((item) => item !== id)
}
</script>

<template>
  <TransitionGroup v-if="activeFilters" tag="div" name="p-note-filters-chip" class="p-note-filters__active" aria-label="Active filters">
    <button v-for="tag in chosenTags" :key="`tag-${tag.id}`" type="button" class="p-note-filters__pill" :aria-label="`Remove tag filter ${tag.name}`" @click="toggleTag(tag.id, false)">
      <span class="p-note-filters__dot" :style="{ background: tagHex(tag.color) }" />{{ tag.name }}<PIcon name="close" :size="9" />
    </button>
    <button v-if="templateLabel" key="template" type="button" class="p-note-filters__pill" aria-label="Remove template filter" @click="notes.filter.template = null">
      {{ templateLabel }}<PIcon name="close" :size="9" />
    </button>
    <button v-if="notes.filter.pinned" key="pinned" type="button" class="p-note-filters__pill" aria-label="Remove pinned filter" @click="notes.filter.pinned = false">
      Pinned<PIcon name="close" :size="9" />
    </button>
    <button v-if="notes.filter.archived" key="archived" type="button" class="p-note-filters__pill" aria-label="Remove archived filter" @click="notes.filter.archived = false">
      Archived<PIcon name="close" :size="9" />
    </button>
    <button v-if="notes.filter.openTasks" key="tasks" type="button" class="p-note-filters__pill" aria-label="Remove open tasks filter" @click="notes.filter.openTasks = false">
      Open tasks<PIcon name="close" :size="9" />
    </button>
    <button v-if="notes.filter.agent" key="agent" type="button" class="p-note-filters__pill" aria-label="Remove agent filter" @click="notes.filter.agent = false">
      By an agent<PIcon name="close" :size="9" />
    </button>
    <button v-if="activeFilters > 1" key="clear" type="button" class="p-note-filters__clear" @click="clearFilters">Clear all</button>
  </TransitionGroup>
</template>

<style scoped src="./note-filters.css"></style>
