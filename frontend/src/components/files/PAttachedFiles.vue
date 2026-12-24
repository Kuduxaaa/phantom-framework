<script setup lang="ts">
/**
 * Evidence files of a finding or report: each attached file with the
 * revision pinned as evidence, its size and SHA-256, the note saying
 * what it shows, and marks when the file changed since or was deleted
 * for good. Attach file searches the vault's files in place; every row
 * has a right-click menu (open, download the pinned revision, pin the
 * current version, edit the note, copy the SHA-256, detach). Follows
 * attachment and file changes live.
 */

import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { realtime } from '@/api/realtime'
import { attachmentsApi, filesApi } from '@/api/resources'
import type { AttachmentKind, FileAttachment, VaultFile } from '@/api/fileTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { kindIcon, revisionUrl } from '@/utils/files/kinds'
import { formatBytes } from '@/utils/format'
import { attachmentMenu, type AttachmentAction } from '@/utils/menus/attachment'

interface Props {
  kind:      AttachmentKind
  objectId:  number
  editable?: boolean

  /** Show nothing at all while no file is attached. */
  compact?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  editable: true,
  compact:  false,
})

const router = useRouter()
const ui = useUiStore()
const vaults = useVaultsStore()

const items = ref<FileAttachment[]>([])
const picking = ref<boolean>(false)
const query = ref<string>('')
const found = ref<VaultFile[]>([])
const field = ref<HTMLInputElement | null>(null)
const noting = ref<number | null>(null)
const draft = ref<string>('')

const attachedIds = computed<Set<number>>(() => new Set(items.value.map((item) => item.file_id).filter((id): id is number => id !== null)))

let timer: number | undefined
let searchTimer: number | undefined

async function load(): Promise<void> {
  if (vaults.activeId === null) {
    items.value = []

    return
  }

  try {
    items.value = await attachmentsApi.list(vaults.activeId, props.kind, props.objectId)
  } catch {
    items.value = []
  }
}

function later(): void {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => void load(), 300)
}

async function search(): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  try {
    found.value = (await filesApi.list(vaults.activeId, { search: query.value.trim() || undefined, limit: 8, sort: 'updated', order: 'desc' })).items
  } catch (error) {
    ui.fail(error)
  }
}

async function startPick(): Promise<void> {
  picking.value = !picking.value

  if (picking.value) {
    query.value = ''
    void search()
    await nextTick()
    field.value?.focus()
  }
}

async function attach(file: VaultFile): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  try {
    await attachmentsApi.create(vaults.activeId, { file_id: file.id, kind: props.kind, object_id: props.objectId })
    picking.value = false
    ui.notify(t('files.done.attached', { name: file.name }))
    await load()
  } catch (error) {
    ui.fail(error)
  }
}

async function startNote(item: FileAttachment): Promise<void> {
  noting.value = item.id
  draft.value = item.note ?? ''
  await nextTick()
  document.getElementById(`p-attached-note-${item.id}`)?.focus()
}

async function saveNote(item: FileAttachment): Promise<void> {
  if (noting.value !== item.id || vaults.activeId === null) {
    return
  }

  noting.value = null

  if ((item.note ?? '') !== draft.value.trim()) {
    await attachmentsApi.update(vaults.activeId, item.id, { note: draft.value.trim() || null }).catch(ui.fail)
    await load()
  }
}

async function run(action: AttachmentAction, item: FileAttachment): Promise<void> {
  const vaultId = vaults.activeId

  if (vaultId === null) {
    return
  }

  if (action === 'open' && item.file_id !== null) {
    void router.push({ path: '/files', query: { file: String(item.file_id) } })
  } else if (action === 'download' && item.file_id !== null && item.revision !== null) {
    const link = document.createElement('a')

    link.href = revisionUrl(vaultId, item.file_id, item.revision)
    link.download = item.name
    link.rel = 'noopener'
    link.click()
  } else if (action === 'repin') {
    await attachmentsApi.update(vaultId, item.id, { repin: true }).then(() => ui.notify(t('files.done.repinned'))).catch(ui.fail)
    await load()
  } else if (action === 'note') {
    await startNote(item)
  } else if (action === 'copyHash') {
    await navigator.clipboard.writeText(item.sha256).then(() => ui.notify(t('files.done.copiedHash'))).catch(ui.fail)
  } else if (action === 'detach') {
    await attachmentsApi.remove(vaultId, item.id).then(() => ui.notify(t('files.done.detached'))).catch(ui.fail)
    await load()
  }
}

function onKey(event: KeyboardEvent, item: FileAttachment): void {
  if (event.key === 'Enter') {
    event.preventDefault()
    void run('open', item)
  } else if (event.key === 'Delete' && props.editable) {
    event.preventDefault()
    void run('detach', item)
  }
}

const stops = [
  realtime.on('attachment.updated', later),
  realtime.on('attachment.deleted', later),
  realtime.on('file.updated', later),
  realtime.on('file.deleted', later),
]

watch(query, () => {
  window.clearTimeout(searchTimer)
  searchTimer = window.setTimeout(() => void search(), 180)
})

watch(() => [props.kind, props.objectId, vaults.activeId], () => {
  picking.value = false
  noting.value = null
  void load()
}, { immediate: true })

onBeforeUnmount(() => {
  stops.forEach((stop) => stop())
  window.clearTimeout(timer)
  window.clearTimeout(searchTimer)
})
</script>

<template>
  <section v-if="!compact || items.length" class="p-attached" :aria-label="t('files.attached.title')">
    <header class="p-attached__head">
      <h3>{{ t('files.attached.title') }} <span v-if="items.length">{{ items.length }}</span></h3>
      <button v-if="editable" type="button" class="p-attached__add" :aria-expanded="picking" @click="startPick">
        <PIcon name="plus" :size="12" />
        {{ t('files.attached.attach') }}
      </button>
    </header>

    <div v-if="picking" class="p-attached__pick" @keydown.esc.stop.prevent="picking = false">
      <input ref="field" v-model="query" type="search" :placeholder="t('files.attached.search')" :aria-label="t('files.attached.search')" />
      <ul role="listbox" :aria-label="t('files.attached.search')">
        <li v-for="file in found" :key="file.id">
          <button type="button" role="option" :aria-selected="false" :disabled="attachedIds.has(file.id)" @click="attach(file)">
            <PIcon :name="kindIcon(file.kind)" :size="13" />
            <span class="p-attached__pick-name">{{ file.name }}</span>
            <span class="p-attached__pick-size">{{ formatBytes(file.size) }}</span>
          </button>
        </li>
        <li v-if="!found.length" class="p-attached__empty">{{ t('files.attached.noMatch') }}</li>
      </ul>
    </div>

    <p v-if="!items.length && !picking" class="p-attached__empty">{{ t('files.attached.none') }}</p>

    <ul v-else-if="items.length" class="p-attached__list">
      <li v-for="item in items" :key="item.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-attached__row" :class="{ 'is-gone': !item.file_exists }" tabindex="0" role="button" @dblclick="run('open', item)" @keydown="onKey($event, item)">
              <PIcon name="file" :size="14" class="p-attached__icon" />

              <div class="p-attached__main">
                <div class="p-attached__name">
                  <span :title="item.name">{{ item.name }}</span>
                  <span v-if="item.file_exists && item.file_name && item.file_name !== item.name" class="p-attached__renamed">{{ t('files.attached.renamed', { name: item.file_name }) }}</span>
                  <span v-if="!item.file_exists" class="p-attached__mark is-gone" :title="t('files.attached.deletedHint')">{{ t('files.attached.deleted') }}</span>
                  <span v-else-if="item.changed" class="p-attached__mark is-changed" :title="t('files.attached.changedHint')">{{ t('files.attached.changed') }}</span>
                </div>

                <div class="p-attached__meta">
                  <span v-if="item.revision !== null">{{ t('files.attached.revision', { number: item.revision }) }}</span>
                  <span>{{ formatBytes(item.size) }}</span>
                  <code :title="`SHA-256 ${item.sha256}${item.app_version ? ` · attached with Phantom ${item.app_version}` : ''}`">{{ item.sha256.slice(0, 12) }}</code>
                  <span v-if="item.actor === 'agent'" class="p-attached__agent">{{ t('files.row.agent') }}</span>
                </div>

                <input
                  v-if="noting === item.id"
                  :id="`p-attached-note-${item.id}`"
                  v-model="draft"
                  class="p-attached__note-field"
                  maxlength="200"
                  :placeholder="t('files.attached.notePlaceholder')"
                  @keydown.enter.prevent="saveNote(item)"
                  @keydown.esc.stop.prevent="noting = null"
                  @blur="saveNote(item)"
                />
                <p v-else-if="item.note" class="p-attached__note">{{ item.note }}</p>
              </div>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="attachmentMenu(item, editable)" :label="item.name" @pick="(action) => run(action, item)" />
        </ContextMenu>
      </li>
    </ul>
  </section>
</template>

<style scoped src="./attached-files.css"></style>
