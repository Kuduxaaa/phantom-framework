<script setup lang="ts">
/**
 * "Save view" in the history toolbar: a small popover asking for a name
 * that saves the current filters (on top of an open saved view) as a
 * pinned saved view on the backend, then opens it.
 */

import { nextTick, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { HistoryViewQuery } from '@/api/annotationTypes'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import { toViewQuery, type HistoryFilters } from '@/utils/historyQuery'

interface Props {
  filters:   HistoryFilters
  viewQuery: HistoryViewQuery | null
}

const props = defineProps<Props>()

const emit = defineEmits<{ saved: [id: number] }>()

const annotations = useAnnotationsStore()
const ui = useUiStore()

const open = ref<boolean>(false)
const name = ref<string>('')
const saving = ref<boolean>(false)
const field = ref<HTMLInputElement | null>(null)

watch(open, async (value) => {
  if (value) {
    name.value = ''
    await nextTick()
    field.value?.focus()
  }
})

async function save(): Promise<void> {
  const value = name.value.trim()

  if (!value || saving.value) {
    return
  }

  saving.value = true

  try {
    const view = await annotations.createView({ name: value, query: toViewQuery(props.filters, props.viewQuery), pinned: true })

    ui.notify(`Saved view ${view.name}`)
    open.value = false
    emit('saved', view.id)
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <Popover v-model:open="open">
    <PopoverTrigger as-child>
      <button type="button" class="p-saveview__trigger" title="Save these filters as a view">
        <PIcon name="plus" :size="12" />
        Save view
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" class="p-0">
      <form class="p-saveview" @submit.prevent="save">
        <label for="p-saveview-name">Save filters as a view</label>
        <input id="p-saveview-name" ref="field" v-model="name" type="text" maxlength="64" placeholder="e.g. Auth endpoints" spellcheck="false" />
        <div class="p-saveview__actions">
          <span>Pinned to the sidebar</span>
          <button type="submit" :disabled="!name.trim() || saving">Save</button>
        </div>
      </form>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-saveview__trigger {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  white-space: nowrap;
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-saveview__trigger:hover,
.p-saveview__trigger[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-saveview {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 260px;
  padding: 12px;
}

.p-saveview label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-saveview input {
  height: 34px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-saveview input:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-saveview__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-saveview__actions button {
  height: 28px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--bg);
  background: var(--fg);
  transition: opacity var(--dur-fast) var(--ease);
}

.p-saveview__actions button:disabled {
  opacity: 0.4;
}
</style>
