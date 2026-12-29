<script setup lang="ts">
/**
 * "Replace with payload" for a selection in an editable message (the
 * Repeater request, any editable message view), inside the shared
 * selection menu. Lists this workspace's and the global collections; opening
 * one loads its first 50 payloads, and picking one emits its exact value
 * for the editor to put in place of the selection.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
} from '@/components/ui/context-menu'
import { payloadsApi } from '@/api/resources'
import type { PayloadItem } from '@/api/payloadTypes'
import { usePayloadsStore } from '@/stores/payloads'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const LIMIT = 50

const emit = defineEmits<{ insert: [value: string] }>()

const store = usePayloadsStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const loaded = ref<Record<number, PayloadItem[]>>({})

const usable = computed(() => store.collections.filter((item) => !item.archived && item.item_count > 0))

function preview(value: string): string {
  const line = value.replace(/\s+/g, ' ')

  return line.length > 48 ? `${line.slice(0, 48)}…` : line || '(empty)'
}

function onOpen(open: boolean): void {
  if (open && !store.loaded) {
    void store.load()
  }
}

async function openCollection(open: boolean, id: number): Promise<void> {
  if (!open || loaded.value[id] || !workspace.ready) {
    return
  }

  try {
    loaded.value = { ...loaded.value, [id]: (await payloadsApi.items(id, null, LIMIT)).items }
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <ContextMenuSeparator class="bg-hair" />

  <ContextMenuSub @update:open="onOpen">
    <ContextMenuSubTrigger>
      <PIcon name="payload" :size="14" />
      Replace with payload
    </ContextMenuSubTrigger>

    <ContextMenuSubContent class="p-inspay w-64">
      <ContextMenuSub v-for="collection in usable" :key="collection.id" @update:open="(open: boolean) => openCollection(open, collection.id)">
        <ContextMenuSubTrigger>
          <span class="p-inspay__name">{{ collection.name }}</span>
          <span class="p-inspay__meta">{{ collection.item_count.toLocaleString() }}</span>
        </ContextMenuSubTrigger>

        <ContextMenuSubContent class="p-inspay w-72">
          <div class="p-inspay__list">
            <ContextMenuItem v-for="item in loaded[collection.id] ?? []" :key="item.id" class="p-inspay__value" @select="emit('insert', item.value)">
              {{ preview(item.value) }}
            </ContextMenuItem>
          </div>
          <p v-if="!loaded[collection.id]" class="p-inspay__empty">Loading…</p>
          <p v-else-if="collection.item_count > LIMIT" class="p-inspay__empty">First {{ LIMIT }} of {{ collection.item_count.toLocaleString() }}</p>
        </ContextMenuSubContent>
      </ContextMenuSub>

      <p v-if="!usable.length" class="p-inspay__empty">{{ store.loaded ? 'No payloads yet' : 'Loading…' }}</p>
    </ContextMenuSubContent>
  </ContextMenuSub>
</template>

<style scoped>
.p-inspay__list {
  max-height: 280px;
  overflow: auto;
}

.p-inspay__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-inspay__meta {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-inspay__value {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-inspay__empty {
  margin: 0;
  padding: 6px 8px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
