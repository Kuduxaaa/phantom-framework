<script setup lang="ts">
/**
 * "Add to payloads" for selected text, inside the shared selection menu.
 *
 * Lists recently used collections, then this vault's and the global
 * ones, plus an inline field to create a collection and add to it in one
 * step. The exact selected text is stored with its source (flow and
 * message part when known). A selection that still shows a masked
 * secret is refused: the placeholder is not the value.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
} from '@/components/ui/context-menu'
import type { PayloadCollection, PayloadFlowPart } from '@/api/payloadTypes'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { usePayloadsStore } from '@/stores/payloads'
import { useUiStore } from '@/stores/ui'
import { hasMaskedSecret } from '@/utils/payloads'

interface Props {
  text:    string
  flowId?: number | null
  part?:   PayloadFlowPart | null
}

const props = withDefaults(defineProps<Props>(), {
  flowId: null,
  part:   null,
})

const store = usePayloadsStore()
const actions = usePayloadActions()
const ui = useUiStore()

const name = ref<string>('')

const usable = computed(() => store.collections.filter((item) => !item.archived && !item.read_only))
const recent = computed(() => actions.recent.value.map((id) => usable.value.find((item) => item.id === id)).filter((item): item is PayloadCollection => Boolean(item)))
const others = computed(() => usable.value.filter((item) => !actions.recent.value.includes(item.id)))

function onOpen(open: boolean): void {
  if (open && !store.loaded) {
    void store.load()
  }
}

function source() {
  return props.flowId ? { kind: 'flow' as const, id: props.flowId, part: props.part ?? undefined } : { kind: 'manual' as const }
}

function guard(): boolean {
  if (hasMaskedSecret(props.text)) {
    ui.notify('The selection contains a hidden secret. Reveal secrets first, then select again.', 'danger')

    return false
  }

  return true
}

async function add(collection: PayloadCollection): Promise<void> {
  if (guard()) {
    await actions.append(collection.id, { text: props.text, source: source() })
  }
}

async function createAndAdd(): Promise<void> {
  const value = name.value.trim()

  if (!value || !guard()) {
    return
  }

  const created = await actions.create({ name: value })

  if (created) {
    name.value = ''
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    await actions.append(created.id, { text: props.text, source: source() })
  }
}
</script>

<template>
  <ContextMenuSeparator class="bg-hair" />

  <ContextMenuSub @update:open="onOpen">
    <ContextMenuSubTrigger>
      <PIcon name="payload" :size="14" />
      Add to payloads
    </ContextMenuSubTrigger>

    <ContextMenuSubContent class="p-addpay w-64">
      <template v-if="recent.length">
        <ContextMenuLabel class="p-addpay__label">Recent</ContextMenuLabel>
        <ContextMenuItem v-for="item in recent" :key="`r${item.id}`" @select="add(item)">
          <span class="p-addpay__name">{{ item.name }}</span>
          <span class="p-addpay__meta">{{ item.scope === 'global' ? 'Global' : item.item_count.toLocaleString() }}</span>
        </ContextMenuItem>
        <ContextMenuSeparator v-if="others.length" class="bg-hair" />
      </template>

      <div v-if="others.length" class="p-addpay__list">
        <ContextMenuItem v-for="item in others" :key="item.id" @select="add(item)">
          <span class="p-addpay__name">{{ item.name }}</span>
          <span class="p-addpay__meta">{{ item.scope === 'global' ? 'Global' : item.item_count.toLocaleString() }}</span>
        </ContextMenuItem>
      </div>

      <p v-if="!usable.length && store.loaded" class="p-addpay__empty">No collections yet</p>

      <ContextMenuSeparator class="bg-hair" />

      <form class="p-addpay__new" @submit.prevent="createAndAdd" @keydown.stop>
        <PIcon name="plus" :size="13" />
        <input v-model="name" placeholder="New collection…" aria-label="New collection name" maxlength="120" spellcheck="false" />
      </form>
    </ContextMenuSubContent>
  </ContextMenuSub>
</template>

<style scoped>
.p-addpay__label {
  font-size: 11px;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-addpay__list {
  max-height: 240px;
  overflow: auto;
}

.p-addpay__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-addpay__meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-addpay__empty {
  margin: 0;
  padding: 6px 8px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-addpay__new {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 8px;
  color: var(--fg-faint);
}

.p-addpay__new input {
  flex: 1;
  min-width: 0;
  height: 26px;
  border: 0;
  outline: none;
  background: transparent;
  font-size: 13px;
  color: var(--fg);
}
</style>
