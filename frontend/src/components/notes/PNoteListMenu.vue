<script setup lang="ts">
/**
 * The ⋯ of the notes list: what it shows (pinned, open tasks, by an
 * agent, archived, a tag, a template) and in which order, a new folder,
 * the folders without notes, and the graph of notes and their links.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup,
  DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { NoteTemplateName } from '@/api/notesTypes'
import { useNoteListView } from '@/composables/useNoteListView'
import { useAnnotationsStore } from '@/stores/annotations'
import { useNotesStore } from '@/stores/notes'
import { NOTE_SORTS, NOTE_TEMPLATES, type NoteSort } from '@/utils/notes/listView'
import { tagHex } from '@/utils/tagColors'

const empty = defineModel<boolean>('empty', { required: true })

const emit = defineEmits<{ folder: [] }>()

const notes = useNotesStore()
const annotations = useAnnotationsStore()
const { sort } = useNoteListView()

function toggleTag(id: number, on: boolean): void {
  notes.filter.tags = on ? [...notes.filter.tags, id] : notes.filter.tags.filter((item) => item !== id)
}

function setTemplate(value: string): void {
  notes.filter.template = value === 'any' ? null : value as NoteTemplateName
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <slot />
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" :side-offset="6" class="w-56" @close-auto-focus.prevent>
      <DropdownMenuSub>
        <DropdownMenuSubTrigger class="gap-2"><PIcon name="filter" :size="14" />Show only</DropdownMenuSubTrigger>
        <DropdownMenuSubContent class="w-52 max-h-96 overflow-y-auto">
          <DropdownMenuCheckboxItem v-model="notes.filter.pinned" @select.prevent>Pinned</DropdownMenuCheckboxItem>
          <DropdownMenuCheckboxItem v-model="notes.filter.openTasks" @select.prevent>With open tasks</DropdownMenuCheckboxItem>
          <DropdownMenuCheckboxItem v-model="notes.filter.agent" @select.prevent>Written by an agent</DropdownMenuCheckboxItem>
          <DropdownMenuCheckboxItem v-model="notes.filter.archived" @select.prevent>Archived</DropdownMenuCheckboxItem>

          <template v-if="annotations.tags.length">
            <DropdownMenuSeparator />
            <DropdownMenuLabel>Tag</DropdownMenuLabel>
            <DropdownMenuCheckboxItem
              v-for="tag in annotations.tags"
              :key="tag.id"
              :model-value="notes.filter.tags.includes(tag.id)"
              @update:model-value="(on) => toggleTag(tag.id, Boolean(on))"
              @select.prevent
            >
              <span class="p-note-list-menu__dot" :style="{ background: tagHex(tag.color) }" />{{ tag.name }}
            </DropdownMenuCheckboxItem>
          </template>

          <DropdownMenuSeparator />
          <DropdownMenuLabel>Template</DropdownMenuLabel>
          <DropdownMenuRadioGroup :model-value="notes.filter.template ?? 'any'" @update:model-value="(value) => setTemplate(String(value))">
            <DropdownMenuRadioItem value="any" @select.prevent>Any</DropdownMenuRadioItem>
            <DropdownMenuRadioItem v-for="item in NOTE_TEMPLATES" :key="item.value" :value="item.value" @select.prevent>{{ item.label }}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
        </DropdownMenuSubContent>
      </DropdownMenuSub>

      <DropdownMenuSub>
        <DropdownMenuSubTrigger class="gap-2"><PIcon name="chevrons-up-down" :size="14" />Sort by</DropdownMenuSubTrigger>
        <DropdownMenuSubContent class="w-44">
          <DropdownMenuRadioGroup v-model="sort">
            <DropdownMenuRadioItem v-for="item in NOTE_SORTS" :key="item.value" :value="item.value as NoteSort">{{ item.label }}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
        </DropdownMenuSubContent>
      </DropdownMenuSub>

      <DropdownMenuSeparator />
      <DropdownMenuItem @select="emit('folder')"><PIcon name="folder" :size="14" />New folder</DropdownMenuItem>
      <DropdownMenuCheckboxItem v-model="empty">Show empty folders</DropdownMenuCheckboxItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem @select="$router.push({ path: '/notes', query: { view: 'graph' } })"><PIcon name="graph" :size="14" />Graph of notes and links</DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-note-list-menu__dot {
  width: 7px;
  height: 7px;
  flex-shrink: 0;
  border-radius: 50%;
}
</style>
