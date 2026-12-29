<script setup lang="ts">
/**
 * Floating bar shown while several history rows are selected: how many,
 * bookmark or remove the bookmark of all of them, tag them (the tag
 * popover, also opened by `T`), delete them (confirmed in place, also
 * Delete or Backspace), and clear the selection (Esc). Each action is one
 * batch request.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagPopover from '@/components/annotations/PTagPopover.vue'
import { useAnnotationsStore } from '@/stores/annotations'
import { useFlowDeleteStore } from '@/stores/flowDelete'
import { useUiStore } from '@/stores/ui'
import type { ProxyEntry } from '@/types'

interface Props {
  rows: ProxyEntry[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ clear: [] }>()

const tagsOpen = defineModel<boolean>('tagsOpen', { default: false })

const annotations = useAnnotationsStore()
const flowDelete = useFlowDeleteStore()
const ui = useUiStore()

const allStarred = computed<boolean>(() => props.rows.every((row) => row.bookmarked))

async function bookmark(): Promise<void> {
  const value = !allStarred.value

  try {
    await annotations.bookmark(props.rows.map((row) => row.id), value)
    ui.notify(`${value ? 'Bookmarked' : 'Removed bookmark from'} ${props.rows.length.toLocaleString()} requests`)
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <div class="p-bulk" role="toolbar" aria-label="Selected requests">
    <span class="p-bulk__count"><b>{{ rows.length.toLocaleString() }}</b> selected</span>

    <span class="p-bulk__sep" />

    <button type="button" class="p-bulk__action" @click="bookmark">
      <PIcon name="star" :size="13" :class="{ 'is-on': allStarred }" />
      {{ allStarred ? 'Remove bookmark' : 'Bookmark' }}
      <kbd>B</kbd>
    </button>

    <PTagPopover v-model:open="tagsOpen" :targets="rows" side="top" align="center">
      <button type="button" class="p-bulk__action">
        <PIcon name="tag" :size="13" />
        Tags
        <kbd>T</kbd>
      </button>
    </PTagPopover>

    <button type="button" class="p-bulk__action is-danger" @click="flowDelete.ask(rows.map((row) => row.id))">
      <PIcon name="trash" :size="13" />
      Delete
      <kbd>Del</kbd>
    </button>

    <span class="p-bulk__sep" />

    <button type="button" class="p-bulk__action is-quiet" aria-label="Clear selection" @click="emit('clear')">
      <PIcon name="close" :size="12" />
      <kbd>Esc</kbd>
    </button>
  </div>
</template>

<style scoped>
.p-bulk {
  position: absolute;
  left: 50%;
  bottom: 18px;
  z-index: 5;
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 5px;
  border-radius: var(--r-2);
  background: var(--floating);
  box-shadow: var(--shadow-floating), 0 0 0 1px var(--line-strong);
  transform: translateX(-50%);
}

.p-bulk__count {
  padding: 0 10px 0 12px;
  font-size: var(--t-base);
  color: var(--fg-muted);
  white-space: nowrap;
}

.p-bulk__count b {
  font-weight: 500;
  color: var(--fg);
}

.p-bulk__sep {
  width: 1px;
  height: 18px;
  background: var(--line);
}

.p-bulk__action {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  white-space: nowrap;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-bulk__action:hover,
.p-bulk__action[data-state='open'] {
  background: var(--hover);
}

.p-bulk__action.is-danger {
  color: var(--err);
}

.p-bulk__action.is-quiet {
  padding: 0 10px;
  color: var(--fg-faint);
}

.p-bulk__action kbd {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-bulk__action .is-on {
  color: var(--star);
}

.p-bulk__action .is-on :deep(path) {
  fill: currentColor;
}
</style>
