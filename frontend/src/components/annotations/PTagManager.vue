<script setup lang="ts">
/**
 * The workspace's tags in the docked panel: filter, rename, recolour and
 * delete. Changes are saved on the backend at once and reach every open
 * view through `tag.updated`.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PTagRow from './PTagRow.vue'
import { useAnnotationsStore } from '@/stores/annotations'
import { useWorkspaceStore } from '@/stores/workspace'

interface Props {
  open: boolean
}

defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const annotations = useAnnotationsStore()
const workspace = useWorkspaceStore()

const filter = ref<string>('')

const shown = computed(() => {
  const needle = filter.value.trim().toLowerCase()
  const sorted = [...annotations.tags].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))

  return needle ? sorted.filter((tag) => tag.name.toLowerCase().includes(needle)) : sorted
})
</script>

<template>
  <PComposer
    :open="open"
    title="Tags"
    :description="`Click a name to rename it, the dot to change its colour.`"
    @update:open="(value: boolean) => emit('update:open', value)"
  >
    <input v-if="annotations.tags.length > 6" v-model="filter" class="p-tagman__filter" placeholder="Filter tags" spellcheck="false" aria-label="Filter tags" />

    <ul v-if="shown.length" class="p-tagman__list">
      <PTagRow v-for="tag in shown" :key="tag.id" :tag="tag" />
    </ul>

    <p v-else class="p-tagman__empty">
      {{ annotations.tags.length ? 'No tag matches.' : 'No tags yet. Press T on a request in History, or use Tags in its menu, to create one.' }}
    </p>

    <template #footer>
      <PButton variant="ghost" @click="emit('update:open', false)">Done</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-tagman__filter {
  height: 34px;
  padding: 0 12px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tagman__filter:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-tagman__list {
  display: grid;
  gap: 2px;
  margin: 0 -8px;
  padding: 0;
  list-style: none;
}

.p-tagman__empty {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-faint);
}
</style>
