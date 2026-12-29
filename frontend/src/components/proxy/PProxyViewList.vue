<script setup lang="ts">
/**
 * Saved history views in the proxy sidebar: pinned views right under the
 * traffic scopes, the others in their own group. Right-click a view (or
 * Shift+F10 on it) to open it, rename it in place (also F2), pin or unpin
 * it, or delete it after a confirmation in the row (also Delete); the
 * items come from `viewMenu`. Picking a view emits `pick` with its id.
 */

import { nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import type { SavedView } from '@/api/annotationTypes'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import { viewFilterCount } from '@/utils/historyQuery'
import { onMenuKey } from '@/utils/menuKey'
import { viewMenu, type ViewAction } from '@/utils/menus/proxy'

interface Props {
  views:  SavedView[]
  active: number | null
}

defineProps<Props>()

const emit = defineEmits<{
  pick:    [id: number]
  removed: [id: number]
}>()

const annotations = useAnnotationsStore()
const ui = useUiStore()

const renaming = ref<number | null>(null)
const confirming = ref<number | null>(null)
const draft = ref<string>('')
const field = ref<HTMLInputElement[]>([])

async function startRename(view: SavedView): Promise<void> {
  renaming.value = view.id
  draft.value = view.name
  await nextTick()
  field.value[0]?.select()
}

async function rename(view: SavedView): Promise<void> {
  const name = draft.value.trim()

  renaming.value = null

  if (name && name !== view.name) {
    await annotations.updateView(view.id, { name }).catch(ui.fail)
  }
}

function pin(view: SavedView): void {
  annotations.updateView(view.id, { pinned: !view.pinned }).catch(ui.fail)
}

function run(view: SavedView, action: ViewAction): void {
  switch (action) {
    case 'open':   emit('pick', view.id); break
    case 'rename': void startRename(view); break
    case 'pin':    pin(view); break
    case 'delete': confirming.value = view.id; break
  }
}

function onKey(event: KeyboardEvent, view: SavedView): void {
  if (event.key === 'F2') {
    event.preventDefault()
    void startRename(view)
  } else if (event.key === 'Delete') {
    event.preventDefault()
    confirming.value = view.id
  } else {
    onMenuKey(event)
  }
}

async function remove(view: SavedView): Promise<void> {
  confirming.value = null

  try {
    await annotations.deleteView(view.id)
    ui.notify(`Deleted view ${view.name}`)
    emit('removed', view.id)
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <ContextMenu v-for="view in views" :key="view.id" :modal="false">
    <ContextMenuTrigger as-child>
      <div class="p-view" :class="{ 'is-active': active === view.id }">
        <form v-if="renaming === view.id" class="p-view__rename" @submit.prevent="rename(view)">
          <input ref="field" v-model="draft" maxlength="64" aria-label="View name" @blur="rename(view)" @keydown.esc="renaming = null" />
        </form>

        <PRowConfirm v-else-if="confirming === view.id" :message="`Delete ${view.name}?`" @keep="confirming = null" @confirm="remove(view)" />

        <button v-else type="button" class="p-view__item" :title="`${viewFilterCount(view.query)} ${viewFilterCount(view.query) === 1 ? 'filter' : 'filters'}`" @click="emit('pick', view.id)" @keydown="onKey($event, view)">
          <PIcon name="filter" :size="13" />
          <span class="p-view__name">{{ view.name }}</span>
          <PIcon v-if="view.pinned" name="dot" :size="10" class="p-view__pin" />
        </button>
      </div>
    </ContextMenuTrigger>

    <PObjectMenu :items="viewMenu(view.pinned)" :label="view.name" @pick="(action: ViewAction) => run(view, action)" />
  </ContextMenu>
</template>

<style scoped>
.p-view__item {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: 32px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-view__item svg {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-view__item:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-view.is-active .p-view__item {
  background: var(--active);
  color: var(--fg);
}

.p-view__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-view__pin {
  color: var(--fg);
}

.p-view__rename input {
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
</style>
