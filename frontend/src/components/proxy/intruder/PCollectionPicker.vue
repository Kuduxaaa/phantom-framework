<script setup lang="ts">
/**
 * Pick a payload collection of the vault or the global library: a
 * searchable dropdown listing names, scope and item counts.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { PayloadCollection } from '@/api/payloadTypes'
import { payloadsApi } from '@/api/resources'
import { useIntruderStore } from '@/stores/intruder'

interface Props {
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  disabled: false,
})

const model = defineModel<number | null>({ required: true })

const intruder = useIntruderStore()

const collections = ref<PayloadCollection[]>([])
const search = ref<string>('')

const chosen = computed(() => collections.value.find((item) => item.id === model.value) ?? null)
const shown = computed(() => {
  const needle = search.value.trim().toLowerCase()

  return needle ? collections.value.filter((item) => item.name.toLowerCase().includes(needle)) : collections.value
})

async function load(open: boolean): Promise<void> {
  if (open) {
    collections.value = await payloadsApi.collections(intruder.requireVault(), {}).catch(() => [])
  }
}

void load(true)
</script>

<template>
  <DropdownMenu @update:open="load">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-collection-pick" :disabled="disabled">
        <PIcon name="payload" :size="13" />
        <span>{{ chosen ? chosen.name : model ? `Collection #${model}` : 'Choose a collection' }}</span>
        <b v-if="chosen">{{ chosen.item_count.toLocaleString() }}</b>
        <PIcon name="chevron-down" :size="12" />
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-72">
      <input v-model="search" class="p-collection-pick__search" placeholder="Search collections" spellcheck="false" @keydown.stop />

      <DropdownMenuItem v-for="item in shown" :key="item.id" @select="model = item.id">
        <span class="p-collection-pick__name">{{ item.name }}</span>
        <span class="p-collection-pick__meta">{{ item.item_count.toLocaleString() }}</span>
      </DropdownMenuItem>

      <p v-if="!shown.length" class="p-collection-pick__empty">No collections. Create one in Payloads.</p>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-collection-pick {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: 12.5px;
  color: var(--fg);
}

.p-collection-pick span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-collection-pick b {
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-collection-pick__search {
  width: calc(100% - 8px);
  height: 30px;
  margin: 4px;
  padding: 0 10px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: 12.5px;
  color: var(--fg);
}

.p-collection-pick__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-collection-pick__meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-collection-pick__empty {
  margin: 0;
  padding: 10px 12px;
  font-size: 12px;
  color: var(--fg-faint);
}
</style>
