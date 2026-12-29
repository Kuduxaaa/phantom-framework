<script setup lang="ts">
/**
 * Presets submenu of the history's Filter menu: picking one replaces the
 * search, method and status filters with the preset's
 * (`utils/historyPresets`); the entry names the preset the filters
 * currently match.
 */

import { computed } from 'vue'
import {
  DropdownMenuItem,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
} from '@/components/ui/dropdown-menu'
import type { StatusClass } from '@/utils/historyQuery'
import { activePreset, HISTORY_PRESETS, presetFilters, type HistoryPreset } from '@/utils/historyPresets'

const search = defineModel<string>('search', { required: true })
const methods = defineModel<Set<string>>('methods', { required: true })
const statuses = defineModel<Set<StatusClass>>('statuses', { required: true })

const current = computed(() => activePreset({ search: search.value, methods: methods.value, statuses: statuses.value }))

function choose(item: HistoryPreset): void {
  const next = presetFilters(item)

  search.value = next.search
  methods.value = next.methods
  statuses.value = next.statuses
}
</script>

<template>
  <DropdownMenuSub>
    <DropdownMenuSubTrigger>
      Presets
      <span v-if="current" class="p-history__preset-hint">{{ current.label }}</span>
    </DropdownMenuSubTrigger>

    <DropdownMenuSubContent class="w-64">
      <DropdownMenuItem v-for="item in HISTORY_PRESETS" :key="item.id" @select="choose(item)">
        <span class="p-history__preset-label">{{ item.label }}</span>
        <code v-if="item.search" class="p-history__preset-hint">{{ item.search }}</code>
      </DropdownMenuItem>
    </DropdownMenuSubContent>
  </DropdownMenuSub>
</template>

<style scoped>
.p-history__preset-label {
  flex: 1;
}

.p-history__preset-hint {
  margin-left: auto;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}
</style>
