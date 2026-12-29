<script setup lang="ts">
/**
 * The folders that hold notes, over the list: All notes, Unfiled and the
 * tree, under a heading with a button for a new folder. A new folder is
 * named in place, and the workspace's targets are offered as names; notes and folders are moved
 * by dragging them onto a folder (or onto Unfiled for the top level). A
 * folder is never moved into its own subtree. Folders without a note,
 *  which Files may still use, are shown unless the menu hides them.
 */

import { computed, nextTick, ref } from 'vue'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useNotesStore, type FolderFilter } from '@/stores/notes'
import { useTargetsStore } from '@/stores/targets'
import PIcon from '@/components/atoms/PIcon.vue'
import { useUiStore } from '@/stores/ui'
import { subtreeIds, visibleFolders, withNotes } from '@/utils/notes/folders'
import PNoteFolderRow from './PNoteFolderRow.vue'

const notes = useNotesStore()
const folders = useNoteFoldersStore()
const ui = useUiStore()
const targets = useTargetsStore()

const creating = ref<number | null | undefined>(undefined)
const draft = ref<string>('')
const input = ref<HTMLInputElement | null>(null)

const showEmpty = defineModel<boolean>('empty', { required: true })
const kept = ref<Set<number>>(new Set())

const filled = computed(() => withNotes(folders.tree, kept.value))
const rows = computed(() => visibleFolders(showEmpty.value ? folders.tree : filled.value, folders.collapsed))

async function startCreate(parentId: number | null): Promise<void> {
  creating.value = parentId
  draft.value = ''
  await nextTick()
  input.value?.focus()
}

async function create(): Promise<void> {
  if (creating.value === undefined) {
    return
  }

  const name = draft.value.trim()
  const parent = creating.value

  creating.value = undefined
  draft.value = ''

  if (name) {
    const made = await folders.create(name, parent)

    if (made) {
      kept.value = new Set([...kept.value, made.id])
    }
  }
}

function select(folder: FolderFilter): void {
  notes.filter.folder = notes.filter.folder === folder && folder !== 'all' ? 'all' : folder
}

async function drop(payload: string, target: number | null): Promise<void> {
  const [kind, raw] = payload.split(':')
  const id = Number(raw)

  if (kind === 'note') {
    await notes.update(id, { folder_id: target }).then(() => Promise.all([notes.load(), folders.load()])).catch(ui.fail)
  } else if (kind === 'folder' && (target === null || !subtreeIds(folders.folders, id).has(target))) {
    await folders.move(id, target)
  }
}

function onUnfiledDrop(event: DragEvent): void {
  const payload = event.dataTransfer?.getData('application/x-phantom-note')

  if (payload) {
    void drop(payload, null)
  }
}

defineExpose({ create: () => startCreate(null) })
</script>

<template>
  <section class="p-note-folders" aria-label="Folders">
    <header class="p-note-folders__head">
      <span>Folders</span>
      <button type="button" aria-label="New folder" title="New folder" @click="startCreate(null)"><PIcon name="plus" :size="12" /></button>
    </header>
    <button v-if="!rows.length && creating === undefined && notes.filter.folder === 'all'" type="button" class="p-note-folders__hint" @click="startCreate(null)">Group notes by target or topic</button>
    <button v-if="rows.length || notes.filter.folder !== 'all'" type="button" class="p-note-folders__fixed p-nav-row" :class="{ 'is-active': notes.filter.folder === 'all' }" @click="select('all')">All notes</button>
    <button
      v-if="rows.length"
      type="button"
      class="p-note-folders__fixed p-nav-row"
      :class="{ 'is-active': notes.filter.folder === 'unfiled' }"
      @click="select('unfiled')"
      @dragover.prevent
      @drop.prevent="onUnfiledDrop"
    >
      Unfiled
    </button>

    <template v-for="row in rows" :key="row.folder.id">
      <PNoteFolderRow
        :node="row"
        :active="notes.filter.folder === row.folder.id"
        :collapsed="folders.collapsed.has(row.folder.id)"
        @select="select(row.folder.id)"
        @toggle="folders.toggle(row.folder.id)"
        @rename="(name) => folders.rename(row.folder.id, name)"
        @remove="folders.remove(row.folder.id).then(() => notes.load())"
        @subfolder="startCreate(row.folder.id)"
        @drop="(payload) => drop(payload, row.folder.id)"
      />
      <input
        v-if="creating === row.folder.id"
        ref="input"
        v-model="draft"
        class="p-note-folders__input"
        :style="{ marginLeft: `${20 + (row.depth + 1) * 14}px` }"
        placeholder="Folder name"
        maxlength="100"
        aria-label="New folder name"
        @keydown.enter.prevent="create"
        @keydown.esc.stop.prevent="creating = undefined"
        @blur="create"
      />
    </template>

    <input
      v-if="creating === null"
      ref="input"
      v-model="draft"
      class="p-note-folders__input"
      placeholder="Folder name"
      maxlength="100"
      aria-label="New folder name"
      list="p-note-folder-names"
      @keydown.enter.prevent="create"
      @keydown.esc.stop.prevent="creating = undefined"
      @blur="create"
    />
    <datalist id="p-note-folder-names">
      <option v-for="target in targets.items" :key="target.id" :value="target.identifier" />
    </datalist>
  </section>
</template>

<style scoped>
.p-note-folders {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-note-folders__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 26px;
  padding: 0 4px 0 10px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-note-folders__head button {
  width: 22px;
  height: 22px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-subtle);
}

.p-note-folders__head button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-note-folders__hint {
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  text-align: left;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-note-folders__hint:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-note-folders__fixed {
  height: 30px;
  padding: 0 10px;
  border-radius: var(--r-2);
  text-align: left;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-note-folders__fixed:hover,
.p-note-folders__fixed.is-active {
  color: var(--fg);
  background: var(--hover);
}

.p-note-folders__input {
  height: 28px;
  margin: 2px 6px 2px 26px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  font-size: var(--t-base);
  color: var(--fg);
}
</style>
