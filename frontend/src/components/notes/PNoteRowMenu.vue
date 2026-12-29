<script setup lang="ts">
/**
 * The right-click menu of a note in the list: open, rename, pin, move to
 * a folder (or a new one named in place), duplicate, copy its link,
 * export, archive or restore, and delete. Rename and delete happen in the
 * row itself, so the menu only asks the list to start them.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuShortcut,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
} from '@/components/ui/context-menu'
import type { NoteSummary } from '@/api/notesTypes'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { useNoteExport } from '@/composables/useNoteExport'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useNotesStore } from '@/stores/notes'
import { useUiStore } from '@/stores/ui'
import { visibleFolders } from '@/utils/notes/folders'

interface Props {
  note: NoteSummary
}

const props = defineProps<Props>()

const emit = defineEmits<{
  rename: []
  remove: []
}>()

const notes = useNotesStore()
const folders = useNoteFoldersStore()
const ui = useUiStore()
const exporter = useNoteExport()
const agent = useAttachToAgent()

const folderName = ref<string>('')

async function move(folderId: number | null, name: string): Promise<void> {
  if (folderId === props.note.folder_id) {
    return
  }

  if (await notes.change(props.note.id, { folder_id: folderId }, `Moved to ${name}`)) {
    await Promise.all([notes.load(), folders.load()])
  }
}

async function moveToNew(): Promise<void> {
  const name = folderName.value.trim()

  folderName.value = ''

  if (!name) {
    return
  }

  const folder = await folders.create(name, null)

  if (folder) {
    await move(folder.id, folder.name)
  }
}

async function copyLink(): Promise<void> {
  try {
    await navigator.clipboard.writeText(`[[note:${props.note.id}]]`)
    ui.notify('Note link copied; paste it into another note')
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <ContextMenuContent class="w-60">
    <ContextMenuLabel class="p-note-menu__label">{{ note.title }}</ContextMenuLabel>

    <ContextMenuItem @select="notes.open(note.id)">
      <PIcon name="note" :size="14" /> Open
      <ContextMenuShortcut>↵</ContextMenuShortcut>
    </ContextMenuItem>
    <ContextMenuItem @select="emit('rename')">
      <PIcon name="decoder" :size="14" /> Rename
      <ContextMenuShortcut>F2</ContextMenuShortcut>
    </ContextMenuItem>
    <ContextMenuItem @select="agent.attach([{ kind: 'note', id: note.id, label: note.title }])">
      <PIcon name="agent" :size="14" /> Attach to conversation
    </ContextMenuItem>
    <ContextMenuItem @select="notes.change(note.id, { pinned: !note.pinned }, note.pinned ? 'Unpinned' : 'Pinned')">
      <PIcon name="star" :size="14" /> {{ note.pinned ? 'Unpin' : 'Pin' }}
    </ContextMenuItem>

    <ContextMenuSub>
      <ContextMenuSubTrigger class="gap-2"><PIcon name="layers" :size="14" /> Move to</ContextMenuSubTrigger>
      <ContextMenuSubContent class="w-56">
        <ContextMenuItem :disabled="note.folder_id === null" @select="move(null, 'Unfiled')">Unfiled</ContextMenuItem>
        <ContextMenuSeparator v-if="folders.folders.length" class="bg-hair" />
        <ContextMenuItem
          v-for="row in visibleFolders(folders.tree, new Set())"
          :key="row.folder.id"
          :disabled="row.folder.id === note.folder_id"
          :style="{ paddingLeft: `${8 + row.depth * 12}px` }"
          @select="move(row.folder.id, row.folder.name)"
        >
          {{ row.folder.name }}
        </ContextMenuItem>
        <ContextMenuSeparator class="bg-hair" />
        <form class="p-note-menu__new" @submit.prevent="moveToNew">
          <PIcon name="plus" :size="12" />
          <input v-model="folderName" maxlength="100" placeholder="New folder…" aria-label="New folder name" @keydown.stop />
        </form>
      </ContextMenuSubContent>
    </ContextMenuSub>

    <ContextMenuItem @select="notes.duplicate(note.id).then(() => folders.load())">
      <PIcon name="copy" :size="14" /> Duplicate
    </ContextMenuItem>
    <ContextMenuItem @select="copyLink">
      <PIcon name="external" :size="14" /> Copy link
    </ContextMenuItem>

    <ContextMenuSub>
      <ContextMenuSubTrigger class="gap-2"><PIcon name="download" :size="14" /> Export</ContextMenuSubTrigger>
      <ContextMenuSubContent class="w-48" @focus-outside.prevent>
        <ContextMenuItem @select="exporter.run('markdown', note)">Markdown (.md)</ContextMenuItem>
        <ContextMenuItem @select="exporter.run('html', note)">HTML page (.html)</ContextMenuItem>
        <ContextMenuItem @select="exporter.run('pdf', note)">PDF (print dialog)</ContextMenuItem>
      </ContextMenuSubContent>
    </ContextMenuSub>

    <ContextMenuSeparator class="bg-hair" />

    <ContextMenuItem @select="notes.setArchived(note.id, !note.archived_at)">
      <PIcon name="archive" :size="14" /> {{ note.archived_at ? 'Restore' : 'Archive' }}
    </ContextMenuItem>
    <ContextMenuItem class="p-note-menu__danger" @select="emit('remove')">
      <PIcon name="trash" :size="14" /> Delete…
      <ContextMenuShortcut>Del</ContextMenuShortcut>
    </ContextMenuItem>
  </ContextMenuContent>
</template>

<style scoped>
.p-note-menu__label {
  max-width: 100%;
  overflow: hidden;
  font-size: var(--t-xs);
  font-weight: 500;
  white-space: nowrap;
  text-overflow: ellipsis;
  color: var(--fg-faint);
}

.p-note-menu__new {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px 4px;
  color: var(--fg-faint);
}

.p-note-menu__new input {
  flex: 1;
  min-width: 0;
  height: 26px;
  padding: 0 6px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-note-menu__new input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-note-menu__danger {
  color: var(--err);
}
</style>
