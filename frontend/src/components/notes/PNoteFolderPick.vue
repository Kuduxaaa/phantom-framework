<script setup lang="ts">
/**
 * The folder of the open note, under its title: its path, or "No folder".
 * The menu moves the note to another folder, out of every folder, or into
 * a new one named in place (the workspace's targets are offered as names).
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { Note } from '@/api/notesTypes'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useNotesStore } from '@/stores/notes'
import { useTargetsStore } from '@/stores/targets'
import { folderPath, visibleFolders } from '@/utils/notes/folders'

interface Props {
  note: Note
}

const props = defineProps<Props>()

const notes = useNotesStore()
const folders = useNoteFoldersStore()
const targets = useTargetsStore()

const open = ref<boolean>(false)
const name = ref<string>('')

const path = computed<string>(() => folderPath(folders.folders, props.note.folder_id))
const rows = computed(() => visibleFolders(folders.tree, new Set()))

/**
 * Targets that have no top-level folder of their name yet.
 */
const suggested = computed<string[]>(() => {
  const taken = new Set(folders.folders.filter((folder) => folder.parent_id === null).map((folder) => folder.name.toLowerCase()))

  return targets.items.map((target) => target.identifier).filter((identifier) => !taken.has(identifier.toLowerCase())).slice(0, 5)
})

async function move(folderId: number | null, label: string): Promise<void> {
  if (folderId !== props.note.folder_id && (await notes.change(props.note.id, { folder_id: folderId }, `Moved to ${label}`))) {
    await Promise.all([notes.load(), folders.load()])
  }
}

async function moveToNew(label: string = name.value): Promise<void> {
  const wanted = label.trim()

  name.value = ''
  open.value = false

  if (wanted) {
    const folder = await folders.create(wanted, null)

    if (folder) {
      await move(folder.id, folder.name)
    }
  }
}
</script>

<template>
  <DropdownMenu v-model:open="open">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-note-folder" :class="{ 'is-set': path }" :aria-label="path ? `Folder: ${path}` : 'Move to a folder'" title="Move to a folder">
        <PIcon name="folder" :size="13" />
        {{ path || 'No folder' }}
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-60">
      <DropdownMenuItem :disabled="note.folder_id === null" @select="move(null, 'Unfiled')">No folder</DropdownMenuItem>
      <DropdownMenuSeparator v-if="rows.length" class="bg-hair" />
      <DropdownMenuItem v-for="row in rows" :key="row.folder.id" :disabled="row.folder.id === note.folder_id" :style="{ paddingLeft: `${8 + row.depth * 12}px` }" @select="move(row.folder.id, row.folder.name)">
        <PIcon name="folder" :size="13" />
        {{ row.folder.name }}
      </DropdownMenuItem>
      <DropdownMenuSeparator class="bg-hair" />
      <form class="p-note-folder__new" @submit.prevent="moveToNew()">
        <PIcon name="plus" :size="12" />
        <input v-model="name" maxlength="100" placeholder="New folder…" aria-label="New folder name" @keydown.stop />
      </form>
      <DropdownMenuItem v-for="identifier in suggested" :key="identifier" class="p-note-folder__suggest" @select="moveToNew(identifier)">
        <PIcon name="plus" :size="12" />
        {{ identifier }}
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-note-folder {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  max-width: 260px;
  height: 24px;
  padding: 0 7px;
  margin-left: -7px;
  border-radius: var(--r-1);
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: var(--t-base);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-note-folder.is-set {
  color: var(--fg-muted);
}

.p-note-folder:hover,
.p-note-folder[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-note-folder__new {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 8px;
  color: var(--fg-faint);
}

.p-note-folder__new input {
  min-width: 0;
  flex: 1;
  height: 26px;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-note-folder__suggest {
  color: var(--fg-subtle);
}
</style>
