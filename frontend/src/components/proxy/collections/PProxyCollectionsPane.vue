<script setup lang="ts">
/**
 * Request collections: named sets of reusable request definitions. The
 * list of collections sits on the left (create, import a
 * `phantom.collection/1` JSON file, right-click to rename, export or
 * delete); the open collection's requests on the right. Saving the
 * active Repeater tab adds a definition; opening one creates a new
 * Repeater tab, where it is sent under the workspace's scope and rules.
 */

import { computed, onUnmounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { realtime } from '@/api/realtime'
import { collectionsApi } from '@/api/resources'
import type { CollectionDetail, CollectionExport, RequestCollection } from '@/api/collectionTypes'
import { useRepeaterStore } from '@/stores/repeater'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { onMenuKey } from '@/utils/menuKey'
import { requestCollectionMenu, type CollectionRowAction } from '@/utils/menus/collection'
import { counted } from '@/utils/scanView'
import PCollectionItems from './PCollectionItems.vue'
import PImportGraphqlModal from './PImportGraphqlModal.vue'
import PImportOpenApiModal from './PImportOpenApiModal.vue'
import PImportPostmanModal from './PImportPostmanModal.vue'

const emit = defineEmits<{ opened: [] }>()

const ui = useUiStore()
const workspace = useWorkspaceStore()
const repeater = useRepeaterStore()

const collections = ref<RequestCollection[]>([])
const openId = ref<number | null>(null)
const detail = ref<CollectionDetail | null>(null)
const creating = ref<string>('')
const renaming = ref<number | null>(null)
const renameText = ref<string>('')
const confirming = ref<number | null>(null)
const picker = ref<HTMLInputElement | null>(null)
const importingOpenApi = ref<boolean>(false)
const importingPostman = ref<boolean>(false)
const importingGraphql = ref<boolean>(false)

const menuItems = requestCollectionMenu()

const canSave = computed<boolean>(() => detail.value !== null && repeater.activeDetail !== undefined)

async function load(): Promise<void> {
  if (!workspace.ready) {
    collections.value = []
    detail.value = null

    return
  }

  collections.value = await collectionsApi.list()

  if (openId.value !== null && !collections.value.some((row) => row.id === openId.value)) {
    openId.value = null
  }

  openId.value ??= collections.value[0]?.id ?? null
  await loadDetail()
}

async function loadDetail(): Promise<void> {
  detail.value = openId.value === null || !workspace.ready ? null : await collectionsApi.get(openId.value)
}

async function attempt(action: () => Promise<unknown>): Promise<void> {
  try {
    await action()
  } catch (error) {
    ui.fail(error)
  }
}

function create(): Promise<void> {
  const name = creating.value.trim()

  return attempt(async () => {
    if (!name) return

    const row = await collectionsApi.create({ name })
    creating.value = ''
    openId.value = row.id
    await load()
  })
}

function startRename(row: RequestCollection): void {
  renaming.value = row.id
  renameText.value = row.name
}

function rename(row: RequestCollection): Promise<void> {
  const name = renameText.value.trim()
  renaming.value = null

  return attempt(async () => {
    if (name && name !== row.name) {
      await collectionsApi.update(row.id, { name })
      await load()
    }
  })
}

function remove(row: RequestCollection): Promise<void> {
  confirming.value = null

  return attempt(async () => {
    await collectionsApi.remove(row.id)
    await load()
  })
}

function exportOne(row: RequestCollection): Promise<void> {
  return attempt(async () => {
    const data = await collectionsApi.exportOne(row.id)
    const href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')

    link.href = href
    link.download = `${row.name.replace(/[^\w.-]+/g, '-') || 'collection'}.json`
    link.click()
    URL.revokeObjectURL(href)
  })
}

function importFile(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''

  return attempt(async () => {
    if (!file) return

    const data = JSON.parse(await file.text()) as CollectionExport
    const row = await collectionsApi.importOne(data)
    openId.value = row.id
    await load()
    ui.notify(`Imported ${counted(row.item_count, 'request')} into ${row.name}`)
  })
}

function onOpenApiImported(row: RequestCollection): void {
  openId.value = row.id
  void attempt(load)
}

function onPostmanImported(row: RequestCollection): void {
  openId.value = row.id
  void attempt(load)
}

function onGraphqlImported(row: RequestCollection): void {
  openId.value = row.id
  void attempt(load)
}

function saveTab(): Promise<void> {
  return attempt(async () => {
    const tab = repeater.activeDetail

    if (!tab || !detail.value) return

    await collectionsApi.addItem(detail.value.id, {
      name: tab.name || tab.request_line.slice(0, 120) || 'Request', raw: tab.raw, scheme: tab.scheme === 'http' ? 'http' : 'https',
      host: tab.host, port: tab.port, settings: tab.settings, note: tab.note,
    })
    await load()
  })
}

function runMenu(row: RequestCollection, action: CollectionRowAction): void {
  switch (action) {
    case 'rename': startRename(row); break
    case 'export': void exportOne(row); break
    case 'delete': confirming.value = row.id; break
  }
}

function choose(row: RequestCollection): void {
  openId.value = row.id
  void attempt(loadDetail)
}

watch(() => workspace.ready, () => {
  openId.value = null
  void attempt(load)
}, { immediate: true })

const stop = realtime.on('collection.updated', () => void attempt(load))

onUnmounted(stop)
</script>

<template>
  <div class="p-collections">
    <aside class="p-collections__side" aria-label="Collections">
      <form class="p-collections__new" @submit.prevent="create">
        <input v-model="creating" type="text" maxlength="120" placeholder="New collection" aria-label="New collection name" />
        <PButton variant="ghost" size="sm" type="submit" :disabled="!creating.trim()">Add</PButton>
      </form>

      <ul class="p-collections__list" role="listbox" aria-label="Collections">
        <li v-for="row in collections" :key="row.id">
          <PRowConfirm v-if="confirming === row.id" :message="`Delete ${row.name} and its ${counted(row.item_count, 'request')}?`" @keep="confirming = null" @confirm="remove(row)" />
          <input
            v-else-if="renaming === row.id"
            v-model="renameText"
            class="p-collections__rename"
            type="text"
            maxlength="120"
            aria-label="Collection name"
            autofocus
            @keydown.enter.prevent="rename(row)"
            @keydown.escape.prevent="renaming = null"
            @blur="rename(row)"
          />
          <ContextMenu v-else :modal="false">
            <ContextMenuTrigger as-child>
              <button
                type="button"
                role="option"
                class="p-collections__row"
                :class="{ 'is-active': row.id === openId }"
                :aria-selected="row.id === openId"
                @click="choose(row)"
                @keydown="onMenuKey"
                @keydown.delete.prevent="confirming = row.id"
              >
                <PIcon name="folder" :size="14" />
                <span class="p-collections__name">{{ row.name }}</span>
                <span class="p-collections__count">{{ row.item_count }}</span>
              </button>
            </ContextMenuTrigger>
            <PObjectMenu :items="menuItems" :label="row.name" @pick="(action) => runMenu(row, action)" />
          </ContextMenu>
        </li>
      </ul>

      <p v-if="!collections.length" class="p-collections__empty">No collections yet. Name one above, or import an export.</p>

      <div class="p-collections__foot">
        <PButton variant="ghost" size="sm" @click="picker?.click()">Import JSON…</PButton>
        <input ref="picker" type="file" accept="application/json,.json" hidden @change="importFile" />
        <PButton variant="ghost" size="sm" @click="importingOpenApi = true">Import OpenAPI…</PButton>
        <PButton variant="ghost" size="sm" @click="importingPostman = true">Import Postman…</PButton>
        <PButton variant="ghost" size="sm" @click="importingGraphql = true">Import GraphQL…</PButton>
      </div>
    </aside>

    <section class="p-collections__main">
      <template v-if="detail">
        <header class="p-collections__head">
          <div>
            <h1>{{ detail.name }}</h1>
            <p>{{ detail.description || `${counted(detail.item_count, 'request')}. Open one to send it from a new Repeater tab.` }}</p>
          </div>
          <PButton variant="accent" size="sm" :disabled="!canSave" :title="canSave ? '' : 'Open a Repeater tab first'" @click="saveTab">Save Repeater tab here</PButton>
        </header>

        <PCollectionItems :collection="detail" @changed="attempt(load)" @opened="emit('opened')" />
      </template>

      <p v-else class="p-collections__empty is-main">Collections keep requests you send again and again: a login, the API calls of a feature, a test sequence. Name a new one under New collection.</p>
    </section>
  </div>

  <PImportOpenApiModal v-model:open="importingOpenApi" @imported="onOpenApiImported" />
  <PImportPostmanModal v-model:open="importingPostman" @imported="onPostmanImported" />
  <PImportGraphqlModal v-model:open="importingGraphql" @imported="onGraphqlImported" />
</template>

<style scoped src="./collections.css"></style>
