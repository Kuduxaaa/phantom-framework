<script setup lang="ts">
/**
 * The files of the place shown: where you are (a folder path or a
 * place), sort and list or grid view, then the files. Column headers
 * sort; selected files get a bar with bulk actions (move
 * is a drag onto a folder). Files dropped from the computer upload into
 * the folder shown. Arrow keys move between files, Ctrl+A selects all,
 * Escape clears the selection; in the trash, Empty trash asks first.
 */

import { computed, nextTick, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSortHeader from '@/components/table/PSortHeader.vue'
import PTableStatus from '@/components/table/PTableStatus.vue'
import { nextSort } from '@/utils/tableSort'
import PIcon from '@/components/atoms/PIcon.vue'
import type { FileSort, ResearchFile } from '@/api/fileTypes'
import type { MessageKey } from '@/i18n'
import { t, tn } from '@/i18n'
import { useFilesStore } from '@/stores/files'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { folderPath } from '@/utils/notes/folders'
import PFileRow from './PFileRow.vue'

const emit = defineEmits<{
  upload: []
  create: []
}>()

const files = useFilesStore()
const folders = useNoteFoldersStore()

const over = ref<boolean>(false)
const emptying = ref<boolean>(false)
const list = ref<HTMLElement | null>(null)

let anchor: number | null = null

const COLUMNS: { id: FileSort; key: MessageKey }[] = [
  { id: 'name', key: 'files.columns.name' },
  { id: 'kind', key: 'files.columns.kind' },
  { id: 'size', key: 'files.columns.size' },
  { id: 'updated', key: 'files.columns.updated' },
]

const where = computed<string>(() => (typeof files.place === 'number'
  ? folderPath(folders.folders, files.place) || t('files.place.all')
  : t(`files.place.${files.place}`)))

const trash = computed<boolean>(() => files.place === 'trash')
const archived = computed<boolean>(() => files.place === 'archived')
const canAdd = computed<boolean>(() => !trash.value && !archived.value && files.place !== 'recent')
const several = computed<ResearchFile[]>(() => (files.selection))

const viewNext = computed(() => (files.view === 'list'
  ? { value: 'grid' as const, label: t('files.view.grid') }
  : { value: 'list' as const, label: t('files.view.list') }))

function sortBy(id: FileSort): void {
  const next = nextSort({ key: files.sort, order: files.order }, id, id === 'name' || id === 'kind' ? 'asc' : 'desc')

  files.sort = id
  files.order = next.order
}

function pick(file: ResearchFile, mode: 'add' | 'range'): void {
  const index = files.items.findIndex((item) => item.id === file.id)

  if (mode === 'range' && anchor !== null) {
    const [from, to] = [Math.min(anchor, index), Math.max(anchor, index)]

    files.selected = new Set(files.items.slice(from, to + 1).map((item) => item.id))

    return
  }

  anchor = index
  files.toggle(file.id, true)
}

function openFile(id: number): void {
  files.selected = new Set()
  void files.open(id)
}

function focusRow(index: number): void {
  const rows = list.value?.querySelectorAll<HTMLElement>('.p-file-row__hit') ?? []
  const row = rows[Math.max(0, Math.min(index, rows.length - 1))]

  row?.focus()
}

function onKey(event: KeyboardEvent): void {
  const rows = [...(list.value?.querySelectorAll<HTMLElement>('.p-file-row__hit') ?? [])]
  const at = rows.indexOf(document.activeElement as HTMLElement)
  const step = files.view === 'grid' ? Math.max(1, Math.round((list.value?.clientWidth ?? 600) / 180)) : 1

  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'a' && at >= 0) {
    event.preventDefault()
    files.selectAll()
  } else if (event.key === 'Escape' && files.selected.size) {
    files.selected = new Set()
  } else if (at >= 0 && ['ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight'].includes(event.key)) {
    const move = { ArrowDown: step, ArrowUp: -step, ArrowRight: files.view === 'grid' ? 1 : 0, ArrowLeft: files.view === 'grid' ? -1 : 0 }[event.key] ?? 0

    if (move) {
      event.preventDefault()
      focusRow(at + move)

      const next = files.items[Math.max(0, Math.min(at + move, files.items.length - 1))]

      if (next) {
        if (event.shiftKey) {
          anchor ??= at
          pick(next, 'range')
        }
      }
    }
  }
}

function onDrop(event: DragEvent): void {
  over.value = false

  const dropped = [...(event.dataTransfer?.files ?? [])]

  if (dropped.length && canAdd.value) {
    void files.upload(dropped)
  }
}

function onDragOver(event: DragEvent): void {
  if (canAdd.value && event.dataTransfer?.types.includes('Files')) {
    over.value = true
  }
}

async function empty(): Promise<void> {
  emptying.value = false
  await files.emptyTrash()
  await nextTick()
}

function ids(): number[] {
  return several.value.map((item) => item.id)
}
</script>

<template>
  <section
    class="p-file-browser"
    :class="{ 'is-over': over }"
    :aria-label="where"
    @dragover.prevent="onDragOver"
    @dragleave.self="over = false"
    @drop.prevent="onDrop"
  >
    <header class="p-file-browser__head">
      <div class="p-file-browser__where">
        <h1>{{ where }}</h1>
      </div>

      <div class="p-file-browser__tools">
        <template v-if="trash && files.items.length">
          <template v-if="emptying">
            <span class="p-file-browser__ask">{{ t('files.browser.emptyAsk') }}</span>
            <PButton variant="accent" size="sm" @click="empty">{{ t('files.browser.emptyConfirm') }}</PButton>
            <PButton variant="ghost" size="sm" @click="emptying = false">{{ t('files.browser.keep') }}</PButton>
          </template>
          <PButton v-else variant="secondary" size="sm" @click="emptying = true">
            <template #icon><PIcon name="trash" :size="12" /></template>
            {{ t('files.browser.empty') }}
          </PButton>
        </template>

        <button type="button" class="p-file-browser__view" :aria-label="viewNext.label" :title="viewNext.label" @click="files.view = viewNext.value"><PIcon :name="viewNext.value" :size="15" /></button>

        <template v-if="canAdd">
          <PButton variant="ghost" size="md" @click="emit('create')">{{ t('files.side.newFile') }}</PButton>
          <PButton variant="primary" size="md" @click="emit('upload')">{{ t('files.side.upload') }}</PButton>
        </template>
      </div>
    </header>

    <div v-if="several.length" class="p-file-browser__bulk" role="toolbar" :aria-label="t('files.bulk.label')">
      <strong>{{ tn('files.bulk.selected', several.length) }}</strong>
      <template v-if="trash">
        <PButton variant="ghost" size="sm" @click="files.restore(ids())">{{ t('menus.file.restore') }}</PButton>
        <PButton variant="ghost" size="sm" @click="files.purge(ids())">{{ t('menus.file.purge') }}</PButton>
      </template>
      <template v-else>
        <PButton v-if="archived" variant="ghost" size="sm" @click="files.archive(ids(), false)">{{ t('menus.file.unarchive') }}</PButton>
        <PButton v-else variant="ghost" size="sm" @click="files.archive(ids(), true)">{{ t('menus.file.archive') }}</PButton>
        <PButton variant="ghost" size="sm" @click="files.trash(ids())">{{ t('menus.file.trash') }}</PButton>
      </template>
      <span class="p-file-browser__hint">{{ t('files.bulk.moveHint') }}</span>
      <button type="button" class="p-file-browser__clear" @click="files.selected = new Set()">{{ t('files.bulk.clear') }}</button>
    </div>

    <div v-if="files.items.length" class="p-file-browser__table" role="grid" :aria-label="where" :aria-multiselectable="true">
      <div v-if="files.view === 'list'" class="p-file-browser__columns" role="row">
        <span role="columnheader"><span class="sr-only">{{ t('files.browser.kindColumn') }}</span></span>
        <PSortHeader
          v-for="column in COLUMNS"
          :key="column.id"
          as="div"
          :column="column.id"
          :label="t(column.key)"
          :state="{ key: files.sort, order: files.order }"
          :numeric="column.id === 'size'"
          :class="{ 'is-on': files.sort === column.id, 'is-end': column.id === 'size' }"
          @sort="sortBy"
        />
      </div>

      <div
        ref="list"
        class="p-file-browser__list"
        :class="{ 'is-grid': files.view === 'grid' }"
        role="rowgroup"
        @keydown="onKey"
      >
        <PFileRow
          v-for="file in files.items"
          :key="file.id"
          :file="file"
          :selected="files.selected.has(file.id)"
          :tile="files.view === 'grid'"
          @pick="(mode) => pick(file, mode)"
          @open="openFile(file.id)"
        />
      </div>
    </div>

    <PTableStatus
      v-else
      :loading="files.loading && !files.loaded"
      :count="0"
      :error="files.error"
      :empty-title="files.search ? t('files.empty.noMatch') : t(`files.empty.${trash ? 'trash' : archived ? 'archived' : 'title'}`)"
      :empty-hint="files.search || trash || archived ? '' : t('files.empty.hint')"
      @retry="files.load()"
    >
      <template v-if="canAdd && !files.search" #action>
        <PButton variant="secondary" @click="emit('upload')">
          <template #icon><PIcon name="upload" :size="12" /></template>
          {{ t('files.side.upload') }}
        </PButton>
      </template>
    </PTableStatus>

    <p v-if="files.uploading" class="p-file-browser__uploading" role="status">{{ tn('files.browser.uploading', files.uploading) }}</p>
    <div v-if="over" class="p-file-browser__drop" aria-hidden="true">{{ t('files.browser.dropHere', { where }) }}</div>
  </section>
</template>

<style scoped src="./file-browser.css"></style>
