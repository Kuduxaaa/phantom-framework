<script setup lang="ts">
/**
 * Notes sidebar: a new note from scratch or a research template, search
 * (on the backend, every word in title or body), the folders and the
 * notes. A new folder has its own button; filters, order and the graph
 * are in the ⋯ menu.
 * The down arrow in the search moves into the list.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { NoteTemplate } from '@/api/notesTypes'
import { useNoteListView } from '@/composables/useNoteListView'
import { useNotesStore } from '@/stores/notes'
import PNoteFilterBar from './PNoteFilterBar.vue'
import PNoteFolders from './PNoteFolders.vue'
import PNoteList from './PNoteList.vue'
import PNoteListMenu from './PNoteListMenu.vue'
import PNoteSearch from './PNoteSearch.vue'

const notes = useNotesStore()
const { ordered, activeFilters } = useNoteListView()

const list = ref<InstanceType<typeof PNoteList> | null>(null)

const folders = ref<InstanceType<typeof PNoteFolders> | null>(null)
const empty = ref<boolean>(true)

function create(template: NoteTemplate | null): void {
  void notes.create(template ? { template: template.name } : { title: 'Untitled' })
}
</script>

<template>
  <PSecondaryNav title="Notes">
    <template #action>
      <span class="p-notes-side__actions">
        <PNoteListMenu v-model:empty="empty" @folder="folders?.create()">
          <button type="button" class="p-notes-side__new" aria-label="List options" title="List options"><PIcon name="more" :size="15" /></button>
        </PNoteListMenu>

        <button type="button" class="p-notes-side__new" aria-label="New folder" title="New folder" @click="folders?.create()"><PIcon name="folder" :size="15" /></button>

        <DropdownMenu @update:open="(open) => open && notes.loadTemplates()">
          <DropdownMenuTrigger as-child>
            <button type="button" class="p-notes-side__new" aria-label="New note" title="New note">
              <PIcon name="compose" :size="15" />
            </button>
          </DropdownMenuTrigger>

          <DropdownMenuContent align="end" :side-offset="6" class="w-64">
            <DropdownMenuItem @select="create(null)">
              <PIcon name="note" :size="14" />
              Blank note
            </DropdownMenuItem>
            <DropdownMenuSeparator v-if="notes.templates.length" class="bg-hair" />
            <DropdownMenuLabel v-if="notes.templates.length" class="p-notes-side__label">From a template</DropdownMenuLabel>
            <DropdownMenuItem v-for="template in notes.templates" :key="template.name" class="p-notes-side__template" @select="create(template)">
              <strong>{{ template.title.replace(" {date}", "") }}</strong>
              <span>{{ template.description }}</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </span>
    </template>

    <div class="p-notes-side">
      <PNoteSearch :count="ordered.length" @down="list?.focusFirst()" />
      <PNoteFilterBar v-if="activeFilters" />
      <PNoteFolders ref="folders" v-model:empty="empty" />
      <PNoteList ref="list" />
    </div>
  </PSecondaryNav>
</template>

<style scoped>
.p-notes-side {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-notes-side__new {
  width: 28px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-subtle);
}

.p-notes-side__new:hover,
.p-notes-side__new[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-notes-side__actions {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}

.p-notes-side__label {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-notes-side__template {
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
}

.p-notes-side__template span {
  font-size: var(--t-sm);
  line-height: 1.4;
  color: var(--fg-faint);
}
</style>
