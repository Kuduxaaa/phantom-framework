<script setup lang="ts">
/**
 * The File Explorer's sidebar: search by name, All files, Pinned and Recent,
 * the vault's folder tree, which Notes shares, then Unfiled, Archived
 * and Trash. Files dropped on a folder (or on Unfiled) move
 * there; folders move the same way, never into their own subtree. New
 * folders are named in place; an empty tree offers the starter folders.
 * The footer counts files and storage.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import type { IconName } from '@/components/icons/icon-paths'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PNoteFolderRow from '@/components/notes/PNoteFolderRow.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import { filesApi } from '@/api/resources'
import type { FileStats } from '@/api/fileTypes'
import { t, tn } from '@/i18n'
import { formatBytes } from '@/utils/format'
import { useFilesStore, type FilePlace } from '@/stores/files'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { subtreeIds, visibleFolders } from '@/utils/notes/folders'

const files = useFilesStore()
const folders = useNoteFoldersStore()
const ui = useUiStore()
const vaults = useVaultsStore()

const stats = ref<FileStats | null>(null)
const creating = ref<number | null | undefined>(undefined)
const draft = ref<string>('')
const input = ref<HTMLInputElement[] | HTMLInputElement | null>(null)

const TOP = 3

const PLACES: { id: Exclude<FilePlace, number>; icon: IconName }[] = [
  { id: 'all', icon: 'file' },
  { id: 'pinned', icon: 'star' },
  { id: 'recent', icon: 'clock' },
  { id: 'unfiled', icon: 'layers' },
  { id: 'archived', icon: 'archive' },
  { id: 'trash', icon: 'trash' },
]

const rows = computed(() => visibleFolders(folders.tree, folders.collapsed))

/**
 * No folder has a subfolder, so the rows need no room for arrows.
 */
const flat = computed<boolean>(() => folders.folders.every((folder) => folder.parent_id === null))

const footer = computed<string>(() => (stats.value
  ? t('files.side.footer', { files: tn('files.side.count', stats.value.files), size: formatBytes(stats.value.bytes) })
  : ''))

async function loadStats(): Promise<void> {
  const vault = vaults.activeId

  stats.value = vault === null ? null : await filesApi.stats(vault).catch(() => null)
}

async function startCreate(parentId: number | null): Promise<void> {
  creating.value = parentId
  draft.value = ''
  await nextTick()

  const field = Array.isArray(input.value) ? input.value[0] : input.value

  field?.focus()
}

async function createFolder(): Promise<void> {
  if (creating.value === undefined) {
    return
  }

  const name = draft.value.trim()
  const parent = creating.value

  creating.value = undefined
  draft.value = ''

  if (name) {
    await folders.create(name, parent)
  }
}

/**
 * Add the usual top-level folders (Research, Evidence, Payloads and so on) the vault lacks.
 */
async function starter(): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  await filesApi.starterFolders(vaults.activeId).then(() => folders.load()).catch(ui.fail)
}

async function drop(payload: string, target: number | null): Promise<void> {
  const [kind, raw] = payload.split(':')
  const id = Number(raw)

  if (kind === 'file') {
    const ids = files.selected.has(id) ? [...files.selected] : [id]

    await files.move(ids, target)
  } else if (kind === 'folder' && (target === null || !subtreeIds(folders.folders, id).has(target))) {
    await folders.move(id, target)
  }
}

function onUnfiledDrop(event: DragEvent): void {
  const payload = event.dataTransfer?.getData('application/x-phantom-note')

  if (payload) {
    void drop(payload, null).catch(ui.fail)
  }
}

onMounted(() => void loadStats())

watch(() => files.items, () => void loadStats())
</script>

<template>
  <PSecondaryNav :title="t('files.title')" :footer="footer">

    <div class="p-file-side__search">
      <PSearchInput v-model="files.search" :placeholder="t('files.side.search')" />
    </div>

    <nav class="p-file-side__places" :aria-label="t('files.side.places')">
      <PNavRow
        v-for="item in PLACES.slice(0, TOP)"
        :key="item.id"
        :label="t(`files.place.${item.id}`)"
        :active="files.place === item.id"
        @click="files.show(item.id)"
      >
        <template #leading><PIcon :name="item.icon" :size="13" /></template>
      </PNavRow>
    </nav>

    <section class="p-file-side__folders" :class="{ 'is-flat': flat }" :aria-label="t('files.side.folders')">
      <div class="p-file-side__head">
        <span>{{ t('files.side.folders') }}</span>
        <button type="button" :aria-label="t('files.side.newFolder')" :title="t('files.side.newFolder')" @click="startCreate(null)">
          <PIcon name="plus" :size="13" />
        </button>
      </div>

      <template v-for="row in rows" :key="row.folder.id">
        <PNoteFolderRow
          :node="row"
          :active="files.place === row.folder.id"
          :collapsed="folders.collapsed.has(row.folder.id)"
          :show-label="t('files.side.showFiles')"
          :count="null"
          @select="files.show(row.folder.id)"
          @toggle="folders.toggle(row.folder.id)"
          @rename="(name: string) => folders.rename(row.folder.id, name)"
          @remove="folders.remove(row.folder.id).then(() => files.load())"
          @subfolder="startCreate(row.folder.id)"
          @drop="(payload: string) => drop(payload, row.folder.id)"
        />
        <input
          v-if="creating === row.folder.id"
          ref="input"
          v-model="draft"
          class="p-file-side__input"
          :style="{ marginLeft: `${20 + (row.depth + 1) * 14}px` }"
          :placeholder="t('files.side.folderName')"
          maxlength="100"
          :aria-label="t('files.side.folderName')"
          @keydown.enter.prevent="createFolder"
          @keydown.esc.stop.prevent="creating = undefined"
          @blur="createFolder"
        />
      </template>

      <input
        v-if="creating === null"
        ref="input"
        v-model="draft"
        class="p-file-side__input"
        :placeholder="t('files.side.folderName')"
        maxlength="100"
        :aria-label="t('files.side.folderName')"
        @keydown.enter.prevent="createFolder"
        @keydown.esc.stop.prevent="creating = undefined"
        @blur="createFolder"
      />

      <div v-if="!rows.length && creating === undefined" class="p-file-side__quiet">
        <p>{{ t('files.side.noFolders') }}</p>
        <button type="button" @click="starter">{{ t('files.side.starter') }}</button>
      </div>
    </section>

    <nav class="p-file-side__places is-last" :aria-label="t('files.side.other')">
      <PNavRow
        v-for="item in PLACES.slice(TOP)"
        :key="item.id"
        :label="t(`files.place.${item.id}`)"
        :active="files.place === item.id"
        @click="files.show(item.id)"
        @dragover.prevent
        @drop.prevent="item.id === 'unfiled' && onUnfiledDrop($event)"
      >
        <template #leading><PIcon :name="item.icon" :size="13" /></template>
      </PNavRow>
    </nav>
  </PSecondaryNav>
</template>

<style scoped>
.p-file-side__search {
  padding: 0 0 8px;
}

.p-file-side__places {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-file-side__places.is-last {
  margin-top: 14px;
}

.p-file-side__folders.is-flat :deep(.p-folder-row__chev) {
  display: none;
}

.p-file-side__folders.is-flat :deep(.p-folder-row) {
  padding-left: 8px !important;
}

.p-file-side__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  padding: 14px 6px 4px;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-file-side__head button {
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 5px;
  color: var(--fg-faint);
}

.p-file-side__head button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-file-side__input {
  height: 28px;
  margin: 2px 6px 2px 26px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  font-size: 13px;
  color: var(--fg);
}

.p-file-side__quiet {
  padding: 6px 8px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-file-side__quiet p {
  margin: 0 0 6px;
}

.p-file-side__quiet button {
  font-size: 12px;
  color: var(--fg-muted);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-file-side__quiet button:hover {
  color: var(--fg);
}
</style>
