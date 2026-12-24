<script setup lang="ts">
/**
 * The request definitions of one collection, in order. Enter or a
 * double click opens a definition as a new Repeater tab; each row has a
 * right-click menu (also on the menu key) to open, rename, move, copy
 * the raw request or remove it, the last confirmed in the row.
 */

import { ref } from 'vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { collectionsApi, repeaterApi } from '@/api/resources'
import type { CollectionDetail, CollectionItem } from '@/api/collectionTypes'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useRepeaterStore } from '@/stores/repeater'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import { collectionItemMenu, type CollectionItemAction } from '@/utils/menus/collection'

interface Props {
  collection: CollectionDetail
}

const props = defineProps<Props>()

const emit = defineEmits<{
  changed: []
  opened:  []
}>()

const ui = useUiStore()
const menu = useObjectMenu()
const repeater = useRepeaterStore()

const renaming = ref<number | null>(null)
const renameText = ref<string>('')
const confirming = ref<number | null>(null)

function requestLine(item: CollectionItem): string {
  return item.raw.split(/\r?\n/, 1)[0] || '(empty request)'
}

async function attempt(action: () => Promise<unknown>): Promise<void> {
  try {
    await action()
    emit('changed')
  } catch (error) {
    ui.fail(error)
  }
}

async function open(item: CollectionItem): Promise<void> {
  try {
    const tab = await repeaterApi.create({
      name: item.name, raw: item.raw, scheme: item.scheme, host: item.host, port: item.port, settings: item.settings, note: item.note,
    })

    repeater.upsert(tab)
    repeater.details[tab.id] = tab
    await repeater.select(tab.id)
    emit('opened')
  } catch (error) {
    ui.fail(error)
  }
}

function rename(item: CollectionItem): Promise<void> {
  const name = renameText.value.trim()
  renaming.value = null

  if (!name || name === item.name) {
    return Promise.resolve()
  }

  return attempt(() => collectionsApi.updateItem(props.collection.id, item.id, { name }))
}

function move(item: CollectionItem, by: number): Promise<void> {
  return attempt(() => collectionsApi.updateItem(props.collection.id, item.id, { position: Math.max(0, item.position + by) }))
}

function remove(item: CollectionItem): Promise<void> {
  confirming.value = null

  return attempt(() => collectionsApi.removeItem(props.collection.id, item.id))
}

function run(item: CollectionItem, action: CollectionItemAction): void {
  switch (action) {
    case 'open':   void open(item); break
    case 'rename': renaming.value = item.id; renameText.value = item.name; break
    case 'up':     void move(item, -1); break
    case 'down':   void move(item, 1); break
    case 'copy':   void menu.copy(item.raw, 'Request copied'); break
    case 'remove': confirming.value = item.id; break
  }
}
</script>

<template>
  <ol class="p-coll-items" aria-label="Requests">
    <li v-for="item in collection.items" :key="item.id">
      <PRowConfirm v-if="confirming === item.id" :message="`Remove ${item.name}?`" :action="'Remove'" @keep="confirming = null" @confirm="remove(item)" />
      <input
        v-else-if="renaming === item.id"
        v-model="renameText"
        class="p-coll-items__rename"
        type="text"
        maxlength="255"
        aria-label="Request name"
        autofocus
        @keydown.enter.prevent="rename(item)"
        @keydown.escape.prevent="renaming = null"
        @blur="rename(item)"
      />
      <ContextMenu v-else :modal="false">
        <ContextMenuTrigger as-child>
          <button
            type="button"
            class="p-coll-items__row"
            :title="`${item.name}: Enter or double click opens it in Repeater`"
            @dblclick="open(item)"
            @keydown.enter.prevent="open(item)"
            @keydown.delete.prevent="confirming = item.id"
            @keydown="onMenuKey"
          >
            <span class="p-coll-items__index">{{ item.position + 1 }}</span>
            <span class="p-coll-items__text">
              <strong>{{ item.name }}</strong>
              <code>{{ requestLine(item) }}</code>
            </span>
            <span class="p-coll-items__host">{{ item.host ? `${item.scheme}://${item.host}${item.port ? `:${item.port}` : ''}` : 'no target' }}</span>
            <span v-if="item.actor === 'agent'" class="p-coll-items__agent">agent</span>
          </button>
        </ContextMenuTrigger>
        <PObjectMenu :items="collectionItemMenu(item, collection.items.length)" :label="item.name" @pick="(action) => run(item, action)" />
      </ContextMenu>
    </li>
  </ol>

  <p v-if="!collection.items.length" class="p-coll-items__empty">No requests yet. Open a Repeater tab, then save it here.</p>
</template>

<style scoped src="./collection-items.css"></style>
