<script setup lang="ts">
/**
 * One collection in the payload sidebar: name, category and item count.
 * Click opens it; right click (or Shift+F10) opens its menu
 * (`collectionMenu`, the same as the open collection's ⋯ menu). F2
 * renames in place (Enter or leaving the field saves, Escape cancels);
 * Delete asks in the row.
 */

import { computed, nextTick, ref } from 'vue'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { PayloadCollection } from '@/api/payloadTypes'
import { usePayloadCollectionMenu } from '@/composables/usePayloadCollectionMenu'
import { usePayloadsStore } from '@/stores/payloads'
import { collectionMenu } from '@/utils/menus/payloads'

interface Props {
  collection: PayloadCollection
  active:     boolean
}

const props = defineProps<Props>()

const store = usePayloadsStore()
const menu = usePayloadCollectionMenu()

const step = ref<'rename' | 'delete' | null>(null)
const draft = ref<string>('')
const field = ref<HTMLInputElement | null>(null)
const root = ref<HTMLElement | null>(null)

const items = computed(() => collectionMenu(props.collection, true))

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('.p-nav-row')?.focus())
}

async function start(next: 'rename' | 'delete'): Promise<void> {
  step.value = next

  if (next === 'rename') {
    draft.value = props.collection.name
    await nextTick()
    field.value?.select()
  }
}

async function rename(save: boolean): Promise<void> {
  if (step.value !== 'rename') {
    return
  }

  const name = draft.value.trim()

  step.value = null

  if (save && name && name !== props.collection.name) {
    await menu.actions.update(props.collection.id, { name })
  }

  refocus()
}

async function remove(): Promise<void> {
  step.value = null
  await menu.actions.remove(props.collection)
}

function keep(): void {
  step.value = null
  refocus()
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'F2') {
    event.preventDefault()
    void start('rename')
  } else if (event.key === 'Delete') {
    event.preventDefault()
    void start('delete')
  }
}
</script>

<template>
  <div ref="root">
    <input
      v-if="step === 'rename'"
      ref="field"
      v-model="draft"
      class="p-payrow-rename"
      maxlength="200"
      aria-label="Collection name"
      @keydown.enter.prevent="rename(true)"
      @keydown.esc.stop.prevent="rename(false)"
      @blur="rename(true)"
    />

    <PRowConfirm
      v-else-if="step === 'delete'"
      :message="`Delete ${collection.name} (${collection.item_count.toLocaleString()} items)?`"
      @keep="keep"
      @confirm="remove"
    />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <PNavRow
          :label="collection.name"
          :sub="collection.category ?? undefined"
          :active="active"
          :class="{ 'is-archived': collection.archived }"
          @click="store.open(collection.id)"
          @keydown="onKey"
        >
          <template #trailing>
            <span v-if="collection.item_count" class="p-payrow-count">{{ collection.item_count.toLocaleString() }}</span>
          </template>
        </PNavRow>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="collection.name" @pick="(action) => menu.run(collection, action, start)" />
    </ContextMenu>
  </div>
</template>

<style scoped>
.p-payrow-rename {
  width: 100%;
  height: 32px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-payrow-count {
  font-size: var(--t-sm);
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}

.is-archived {
  opacity: 0.55;
}
</style>
