<script setup lang="ts">
/**
 * Where a file is evidence: the findings and reports it is attached to,
 * each with the revision pinned, and Attach to… searching the workspace's
 * findings and reports in place. A final report is shown but cannot be
 * picked until it is reopened. Every row has a right-click menu (open,
 * pin the current version, copy the SHA-256, detach). The file menu's
 * Attach as evidence opens the search here.
 */

import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { realtime } from '@/api/realtime'
import { attachmentsApi, findingsApi, reportsApi } from '@/api/resources'
import type { AttachmentKind, FileAttachment, ResearchFile } from '@/api/fileTypes'
import type { ReportSummary } from '@/api/reportTypes'
import type { Finding } from '@/api/types'
import { useOpenObject } from '@/composables/useOpenObject'
import { t } from '@/i18n'
import { useFilesStore } from '@/stores/files'
import { useUiStore } from '@/stores/ui'
import { attachedToMenu, type AttachmentAction } from '@/utils/menus/attachment'

interface Props {
  file: ResearchFile
}

interface Candidate {
  kind:   AttachmentKind
  id:     number
  label:  string
  detail: string
  locked: boolean
}

const LIMIT = 6

const props = defineProps<Props>()

const files = useFilesStore()
const ui = useUiStore()
const router = useRouter()
const openObject = useOpenObject()

const items = ref<FileAttachment[]>([])
const picking = ref<boolean>(false)
const query = ref<string>('')
const findings = ref<Finding[]>([])
const reports = ref<ReportSummary[]>([])
const field = ref<HTMLInputElement | null>(null)

const editable = computed<boolean>(() => props.file.state !== 'trashed')
const taken = computed<Set<string>>(() => new Set(items.value.map((item) => `${item.kind}:${item.object_id}`)))

const candidates = computed<Candidate[]>(() => {
  const needle = query.value.trim().toLowerCase()
  const found = findings.value.slice(0, LIMIT).map<Candidate>((item) => ({
    kind:   'finding',
    id:     item.id,
    label:  item.title,
    detail: item.severity,
    locked: false,
  }))
  const written = reports.value
    .filter((item) => !needle || item.title.toLowerCase().includes(needle))
    .slice(0, LIMIT)
    .map<Candidate>((item) => ({
      kind:   'report',
      id:     item.id,
      label:  item.title,
      detail: item.status === 'final' ? t('files.attached.final') : t('files.attached.report'),
      locked: item.status === 'final',
    }))

  return [...found, ...written]
})

let timer: number | undefined
let searchTimer: number | undefined

async function load(): Promise<void> {
  items.value = await attachmentsApi.ofFile(props.file.id).catch(() => [])
}

function later(): void {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => void load(), 300)
}

async function search(): Promise<void> {
  try {
    findings.value = await findingsApi.list({ search: query.value.trim() || undefined })
  } catch (error) {
    ui.fail(error)
  }
}

async function startPick(): Promise<void> {
  picking.value = true
  query.value = ''
  reports.value = await reportsApi.list().catch(() => [])
  void search()
  await nextTick()
  field.value?.focus()
}

async function attach(item: Candidate): Promise<void> {
  try {
    await attachmentsApi.create({ file_id: props.file.id, kind: item.kind, object_id: item.id })
    picking.value = false
    ui.notify(t('files.done.attached', { name: item.label }))
    await load()
  } catch (error) {
    ui.fail(error)
  }
}

function open(item: FileAttachment): void {
  if (item.kind === 'finding') {
    openObject('finding', item.object_id)
  } else {
    void router.push({ path: '/reports', query: { report: String(item.object_id) } })
  }
}

async function run(action: AttachmentAction, item: FileAttachment): Promise<void> {
  if (action === 'object') {
    open(item)
  } else if (action === 'repin') {
    await attachmentsApi.update(item.id, { repin: true }).then(() => ui.notify(t('files.done.repinned'))).catch(ui.fail)
    await load()
  } else if (action === 'copyHash') {
    await navigator.clipboard.writeText(item.sha256).then(() => ui.notify(t('files.done.copiedHash'))).catch(ui.fail)
  } else if (action === 'detach') {
    await attachmentsApi.remove(item.id).then(() => ui.notify(t('files.done.detached'))).catch(ui.fail)
    await load()
  }
}

function onKey(event: KeyboardEvent, item: FileAttachment): void {
  if (event.key === 'Enter') {
    event.preventDefault()
    open(item)
  } else if (event.key === 'Delete' && editable.value) {
    event.preventDefault()
    void run('detach', item)
  }
}

const stops = [
  realtime.on('attachment.updated', later),
  realtime.on('attachment.deleted', later),
]

watch(query, () => {
  window.clearTimeout(searchTimer)
  searchTimer = window.setTimeout(() => void search(), 180)
})

watch(() => [props.file.id, props.file.revision], () => {
  picking.value = false
  void load()
}, { immediate: true })

watch(() => [files.evidencePick, props.file.id], () => {
  if (files.evidencePick === props.file.id) {
    files.evidencePick = null

    if (editable.value) {
      void startPick()
    }
  }
}, { immediate: true })

onBeforeUnmount(() => {
  stops.forEach((stop) => stop())
  window.clearTimeout(timer)
  window.clearTimeout(searchTimer)
})
</script>

<template>
  <section v-if="items.length || editable" class="p-attach-to" :aria-label="t('files.attached.attachedTo')">
    <header class="p-attach-to__head">
      <h3>{{ t('files.attached.attachedTo') }} <span v-if="items.length">{{ items.length }}</span></h3>
      <button v-if="editable" type="button" class="p-attach-to__add" :aria-expanded="picking" @click="picking ? (picking = false) : startPick()">
        <PIcon name="plus" :size="12" />
        {{ t('files.attached.attachTo') }}
      </button>
    </header>

    <div v-if="picking" class="p-attach-to__pick" @keydown.esc.stop.prevent="picking = false">
      <input ref="field" v-model="query" type="search" :placeholder="t('files.attached.searchObjects')" :aria-label="t('files.attached.searchObjects')" />
      <ul role="listbox" :aria-label="t('files.attached.searchObjects')">
        <li v-for="item in candidates" :key="`${item.kind}:${item.id}`">
          <button
            type="button"
            role="option"
            :aria-selected="false"
            :disabled="item.locked || taken.has(`${item.kind}:${item.id}`)"
            :title="item.locked ? t('files.attached.finalHint') : undefined"
            @click="attach(item)"
          >
            <PIcon :name="item.kind === 'finding' ? 'shield' : 'file'" :size="12" />
            <span class="p-attach-to__label">{{ item.label }}</span>
            <em>{{ item.detail }}</em>
          </button>
        </li>
        <li v-if="!candidates.length" class="p-attach-to__empty">{{ t('files.attached.noObjects') }}</li>
      </ul>
    </div>

    <p v-if="!items.length && !picking" class="p-attach-to__empty">{{ t('files.attached.nowhere') }}</p>

    <ul v-else-if="items.length" class="p-attach-to__list">
      <li v-for="item in items" :key="item.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <button type="button" class="p-attach-to__row" @click="open(item)" @keydown="onKey($event, item)">
              <PIcon :name="item.kind === 'finding' ? 'shield' : 'file'" :size="12" />
              <span class="p-attach-to__label">{{ item.object_label ?? `${item.kind} ${item.object_id}` }}</span>
              <em v-if="item.changed" class="is-changed" :title="t('files.attached.changedHint')">{{ t('files.attached.changed') }}</em>
              <em v-else-if="item.revision !== null">{{ t('files.attached.revision', { number: item.revision }) }}</em>
            </button>
          </ContextMenuTrigger>
          <PObjectMenu :items="attachedToMenu(item, editable)" :label="item.object_label ?? item.name" @pick="(action) => run(action, item)" />
        </ContextMenu>
      </li>
    </ul>
  </section>
</template>

<style scoped src="./attach-to.css"></style>
