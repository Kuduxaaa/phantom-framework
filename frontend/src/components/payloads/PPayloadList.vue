<script setup lang="ts">
/**
 * The items of the open collection as a virtualized list.
 *
 * Click selects, Ctrl/Cmd+click toggles, Shift+click extends, Ctrl+A
 * selects the whole collection (loaded or not) and Delete removes the
 * selection. Right click (or Shift+F10 on the list) opens the payload
 * menu (`payloadItemMenu`), selecting the row first when it was not
 * selected. More items load as the list nears its end.
 */

import { computed, ref, watch } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import PPayloadBulkBar from './PPayloadBulkBar.vue'
import PPayloadRow from './PPayloadRow.vue'
import type { PayloadCollection, PayloadSelection } from '@/api/payloadTypes'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { usePayloadsStore } from '@/stores/payloads'
import { payloadItemMenu, type PayloadItemAction } from '@/utils/menus/payloads'
import { isMenuKey, onMenuKey } from '@/utils/menuKey'
import { nextSelection, toSelection } from '@/utils/payloads'
import { isKey } from '@/utils/keys'

interface Props {
  collection: PayloadCollection
}

const props = defineProps<Props>()

const ROW_HEIGHT = 34

const store = usePayloadsStore()
const actions = usePayloadActions()
const menu = useObjectMenu()

const scroller = ref<HTMLElement | null>(null)
const selected = ref<Set<number>>(new Set())
const anchor = ref<number | null>(null)
const all = ref<boolean>(false)
const menuRow = ref<number | null>(null)
const editors = new Map<number, { edit: () => void }>()

const virtualizer = useVirtualizer(
  computed(() => ({
    count:            store.items.length,
    getScrollElement: () => scroller.value,
    estimateSize:     () => ROW_HEIGHT,
    overscan:         16,
  })),
)

const rows = computed(() => virtualizer.value.getVirtualItems())
const count = computed<number>(() => (all.value ? props.collection.item_count : selected.value.size))

const menuItems = computed(() => payloadItemMenu(Math.max(count.value, 1), props.collection.archived || props.collection.read_only))

const selection = computed<PayloadSelection>(() => (all.value ? { all: true } : toSelection(selected.value, props.collection.item_count)))

watch(() => props.collection.id, clear)

watch(rows, (visible) => {
  const last = visible[visible.length - 1]

  if (last && last.index >= store.items.length - 40) {
    void store.loadMore()
  }
})

function clear(): void {
  selected.value = new Set()
  anchor.value = null
  all.value = false
}

function select(index: number, event: MouseEvent): void {
  const mode = event.shiftKey ? 'range' : event.ctrlKey || event.metaKey ? 'toggle' : 'single'

  all.value = false
  selected.value = nextSelection(selected.value, index, anchor.value, mode)

  if (mode !== 'range') {
    anchor.value = index
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.target instanceof HTMLTextAreaElement) {
    return
  }

  if (isMenuKey(event)) {
    if (!count.value && store.items.length) {
      onRowMenu(0)
    }

    menuRow.value = anchor.value ?? [...selected.value][0] ?? null
    onMenuKey(event)

    return
  }

  if ((event.ctrlKey || event.metaKey) && isKey(event, 'a')) {
    event.preventDefault()
    all.value = true
    selected.value = new Set(store.items.map((_item, index) => index))
  } else if (event.key === 'Escape') {
    clear()
  } else if ((event.key === 'Delete' || event.key === 'Backspace') && count.value && !props.collection.archived && !props.collection.read_only) {
    event.preventDefault()
    void remove()
  }
}

async function remove(): Promise<void> {
  if (await actions.removeItems(props.collection.id, selection.value)) {
    clear()
  }
}

/**
 * Right click on a row: select it unless it is already selected.
 */
function onRowMenu(index: number): void {
  menuRow.value = index

  if (!all.value && !selected.value.has(index)) {
    selected.value = new Set([index])
    anchor.value = index
  }
}

function copyValues(): void {
  const indices = all.value ? store.items.map((_item, index) => index) : [...selected.value].sort((a, b) => a - b)
  const values = indices.map((index) => store.items[index]?.value).filter((value): value is string => value !== undefined)

  void menu.copy(values.join('\n'), values.length === 1 ? 'Payload copied' : `${values.length.toLocaleString()} payloads copied`)
}

function runMenu(action: PayloadItemAction): void {
  switch (action) {
    case 'edit':       editors.get(menuRow.value ?? -1)?.edit(); break
    case 'copy':       copyValues(); break
    case 'all':        all.value = true; selected.value = new Set(store.items.map((_item, index) => index)); break
    case 'trim':       void normalize({ trim: true }); break
    case 'drop_empty': void normalize({ drop_empty: true }); break
    case 'dedupe':     void normalize({ dedupe: true }); break
    case 'delete':     void remove(); break
  }
}

function setEditor(index: number, row: unknown): void {
  if (row) {
    editors.set(index, row as { edit: () => void })
  } else {
    editors.delete(index)
  }
}

async function normalize(options: { trim?: boolean; drop_empty?: boolean; dedupe?: boolean }): Promise<void> {
  await actions.normalize(props.collection.id, { ...options, selection: selection.value })
  clear()
}
</script>

<template>
  <div class="p-paylist">
    <ContextMenu :modal="false">
      <ContextMenuTrigger as-child :disabled="!store.items.length">
        <div ref="scroller" class="p-paylist__scroll" tabindex="0" role="listbox" aria-multiselectable="true" aria-label="Payloads" @keydown="onKeydown">
          <div class="p-paylist__space" :style="{ height: `${virtualizer.getTotalSize()}px` }">
            <div
              v-for="row in rows"
              :key="store.items[row.index]?.id ?? row.index"
              class="p-paylist__row"
              :style="{ transform: `translateY(${row.start}px)`, height: `${ROW_HEIGHT}px` }"
              @contextmenu="onRowMenu(row.index)"
            >
              <PPayloadRow
                v-if="store.items[row.index]"
                :ref="(element) => setEditor(row.index, element)"
                :item="store.items[row.index]!"
                :number="store.start + row.index + 1"
                :selected="all || selected.has(row.index)"
                :readonly="collection.archived || collection.read_only"
                @select="select(row.index, $event)"
                @save="(value) => actions.editItem(collection.id, store.items[row.index]!.id, value)"
              />
            </div>
          </div>

          <p v-if="store.nextCursor" class="p-paylist__more">Loading more…</p>
        </div>
      </ContextMenuTrigger>

      <PObjectMenu :items="menuItems" :label="count > 1 ? `${count.toLocaleString()} payloads` : 'Payload'" @pick="runMenu" />
    </ContextMenu>

    <PPayloadBulkBar
      :count="count"
      :readonly="collection.archived || collection.read_only"
      @delete="remove"
      @normalize="normalize"
      @clear="clear"
    />
  </div>
</template>

<style scoped>
.p-paylist {
  position: relative;
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-paylist__scroll {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 4px 12px 96px 0;
  outline: none;
}

.p-paylist__space {
  position: relative;
  width: 100%;
}

.p-paylist__row {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
}

.p-paylist__more {
  margin: 0;
  padding: 8px 0 0 78px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
