<script setup lang="ts">
/**
 * Recently closed Repeater tabs (newest first), loaded when the menu
 * opens; choosing one reopens it at the end of the strip with its draft
 * and send history.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useRepeaterStore } from '@/stores/repeater'
import { useUiStore } from '@/stores/ui'
import { fmtRel } from '@/utils/time'
import { tabInfo } from '@/utils/repeater'

const emit = defineEmits<{ reopen: [id: number] }>()

const store = useRepeaterStore()
const ui = useUiStore()

const loading = ref<boolean>(false)

async function opened(open: boolean): Promise<void> {
  if (!open) {
    return
  }

  loading.value = true

  try {
    await store.loadClosed()
  } catch (error) {
    ui.fail(error)
  } finally {
    loading.value = false
  }
}

function label(id: number): string {
  const tab = store.closed.find((item) => item.id === id)

  if (!tab) {
    return ''
  }

  const info = tabInfo(tab)

  return tab.name ?? `${info.method} ${info.host}${info.path}`
}
</script>

<template>
  <DropdownMenu @update:open="opened">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-repeater__icon" aria-label="Recently closed tabs" title="Recently closed (Alt Shift T)">
        <PIcon name="undo" :size="14" />
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-72">
      <DropdownMenuLabel class="p-closed__label">Recently closed</DropdownMenuLabel>

      <div v-if="loading" class="p-closed__empty">Loading…</div>
      <div v-else-if="!store.closed.length" class="p-closed__empty">No closed tabs</div>

      <DropdownMenuItem v-for="tab in store.closed" v-else :key="tab.id" class="p-closed__item" @select="emit('reopen', tab.id)">
        <span class="p-closed__name">{{ label(tab.id) }}</span>
        <span class="p-closed__when">{{ tab.closed_at ? fmtRel(new Date(tab.closed_at)) : '' }}</span>
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-closed__label {
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-closed__empty {
  padding: 10px 8px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-closed__item {
  display: flex;
  gap: 12px;
}

.p-closed__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-closed__when {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>

<style scoped src="./repeater-icon.css"></style>
