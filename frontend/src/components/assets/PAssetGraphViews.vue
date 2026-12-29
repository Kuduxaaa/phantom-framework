<script setup lang="ts">
/**
 * Saved views of the asset graph, in the graph's bar: pick one to show
 * what it saved (page filters, focus and depth, findings and targets,
 * layout, highlight), save what the graph shows now under a name, update
 * the view in use, or delete one. Views live in the workspace, not the
 * browser.
 */

import { ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { assetsApi } from '@/api/resources'
import type { GraphView, GraphViewState } from '@/api/assetTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const props = defineProps<{ state: GraphViewState; current: GraphView | null }>()

const emit = defineEmits<{ apply: [view: GraphView | null] }>()

const ui = useUiStore()
const workspace = useWorkspaceStore()

const views = ref<GraphView[]>([])
const naming = ref<boolean>(false)
const name = ref<string>('')

async function load(): Promise<void> {
  views.value = !workspace.ready ? [] : await assetsApi.graphViews().catch(() => [])
}

watch(() => workspace.ready, () => void load(), { immediate: true })

async function save(): Promise<void> {
  if (!workspace.ready || !name.value.trim()) return

  try {
    const view = await assetsApi.saveGraphView({ name: name.value.trim(), state: props.state })

    naming.value = false
    name.value = ''
    await load()
    emit('apply', view)
    ui.notify(`Saved view "${view.name}"`)
  } catch (failure) {
    ui.fail(failure)
  }
}

async function update(): Promise<void> {
  if (!workspace.ready || !props.current) return

  try {
    await assetsApi.updateGraphView(props.current.id, { state: props.state })
    await load()
    ui.notify(`Updated "${props.current.name}"`)
  } catch (failure) {
    ui.fail(failure)
  }
}

async function remove(view: GraphView): Promise<void> {
  if (!workspace.ready) return

  try {
    await assetsApi.deleteGraphView(view.id)

    if (props.current?.id === view.id) emit('apply', null)

    await load()
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <div class="p-gviews">
    <DropdownMenu @update:open="(open: boolean) => open && load()">
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-gviews__trigger" :class="{ 'is-set': current }">
          <PIcon name="list" :size="12" />
          {{ current ? current.name : 'Views' }}
          <PIcon name="chevron-down" :size="11" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" class="w-64">
        <DropdownMenuLabel>Saved views</DropdownMenuLabel>
        <p v-if="!views.length" class="p-gviews__empty">None yet. Save what the graph shows to come back to it.</p>
        <DropdownMenuItem v-for="view in views" :key="view.id" class="p-gviews__item" @select="emit('apply', view)">
          <span>{{ view.name }}</span>
          <button type="button" class="p-gviews__remove" :aria-label="`Delete view ${view.name}`" title="Delete" @click.stop="remove(view)" @pointerdown.stop>
            <PIcon name="trash" :size="11" />
          </button>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem v-if="current" @select="update">Update "{{ current.name }}"</DropdownMenuItem>
        <DropdownMenuItem @select="naming = true">Save current view…</DropdownMenuItem>
        <DropdownMenuItem v-if="current" @select="emit('apply', null)">Stop using "{{ current.name }}"</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>

    <form v-if="naming" class="p-gviews__name" @submit.prevent="save" @keydown.esc="naming = false">
      <input v-model="name" type="text" maxlength="120" placeholder="View name" aria-label="View name" autofocus />
      <button type="submit" :disabled="!name.trim()">Save</button>
    </form>
  </div>
</template>

<style scoped>
.p-gviews {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.p-gviews__trigger {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 9px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--surface);
  font: inherit;
  font-size: var(--t-sm);
  color: var(--fg-muted);
  cursor: pointer;
}

.p-gviews__trigger:hover,
.p-gviews__trigger[data-state='open'],
.p-gviews__trigger.is-set {
  color: var(--fg);
}

.p-gviews__empty {
  margin: 0;
  padding: 4px 8px 8px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-gviews__item {
  display: flex;
  justify-content: space-between;
}

.p-gviews__remove {
  display: inline-flex;
  padding: 2px;
  border: 0;
  border-radius: var(--r-1);
  background: none;
  color: var(--fg-faint);
  cursor: pointer;
}

.p-gviews__remove:hover {
  color: var(--err);
}

.p-gviews__name {
  display: inline-flex;
  gap: 4px;
}

.p-gviews__name input {
  width: 160px;
  height: 28px;
  padding: 0 8px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font: inherit;
  font-size: var(--t-sm);
  color: var(--fg);
  outline: none;
}

.p-gviews__name button {
  height: 28px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  background: var(--accent);
  font: inherit;
  font-size: var(--t-sm);
  color: var(--on-solid);
  cursor: pointer;
}

.p-gviews__name button:disabled {
  opacity: 0.5;
}
</style>
