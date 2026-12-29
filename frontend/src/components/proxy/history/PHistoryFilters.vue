<script setup lang="ts">
/**
 * The one Filter button of the HTTP history: ready-made filters
 * (`PHistoryPresets`), then type, method, status and tags, each a submenu
 * of checks. What is set shows as chips beside it, removed with a click.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PHistoryPresets from './PHistoryPresets.vue'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { FlowKind } from '@/api/websocketTypes'
import { HISTORY_KINDS, HISTORY_METHODS, HISTORY_STATUSES, toggled, type StatusClass } from '@/composables/useHistoryFilters'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'

interface Option {
  id:    string
  label: string
}

const search = defineModel<string>('search', { required: true })
const methods = defineModel<Set<string>>('methods', { required: true })
const statuses = defineModel<Set<StatusClass>>('statuses', { required: true })
const tagIds = defineModel<Set<number>>('tagIds', { required: true })
const kinds = defineModel<Set<FlowKind>>('kinds', { required: true })

const annotations = useAnnotationsStore()
const ui = useUiStore()

const groups = computed(() => [
  {
    key:      'type',
    label:    'Type',
    options:  HISTORY_KINDS as Option[],
    selected: kinds.value as Set<string>,
    toggle:   (id: string) => (kinds.value = toggled(kinds.value, id as FlowKind)),
  },
  {
    key:      'method',
    label:    'Method',
    options:  HISTORY_METHODS.map((method): Option => ({ id: method, label: method })),
    selected: methods.value,
    toggle:   (id: string) => (methods.value = toggled(methods.value, id)),
  },
  {
    key:      'status',
    label:    'Status',
    options:  HISTORY_STATUSES as Option[],
    selected: statuses.value as Set<string>,
    toggle:   (id: string) => (statuses.value = toggled(statuses.value, id as StatusClass)),
  },
  {
    key:      'tags',
    label:    'Tags',
    options:  annotations.tags.map((tag): Option => ({ id: String(tag.id), label: tag.name })),
    selected: new Set([...tagIds.value].map(String)),
    toggle:   (id: string) => (tagIds.value = toggled(tagIds.value, Number(id))),
  },
].filter((group) => group.options.length))

const chips = computed(() => groups.value.flatMap((group) => group.options
  .filter((option) => group.selected.has(option.id))
  .map((option) => ({ key: `${group.key}:${option.id}`, label: option.label, remove: () => group.toggle(option.id) }))))
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-history__filter" title="Filter requests">
        <PIcon name="filter" :size="14" />
        Filter
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" class="w-60">
      <PHistoryPresets v-model:search="search" v-model:methods="methods" v-model:statuses="statuses" />
      <DropdownMenuSeparator />

      <DropdownMenuSub v-for="group in groups" :key="group.key">
        <DropdownMenuSubTrigger>
          {{ group.label }}
          <span v-if="group.selected.size" class="p-history__set">{{ group.selected.size }}</span>
        </DropdownMenuSubTrigger>
        <DropdownMenuSubContent>
          <DropdownMenuCheckboxItem v-for="option in group.options" :key="option.id" :model-value="group.selected.has(option.id)" @select.prevent="group.toggle(option.id)">
            {{ option.label }}
          </DropdownMenuCheckboxItem>
          <template v-if="group.key === 'tags'">
            <DropdownMenuSeparator />
            <DropdownMenuItem @select="ui.open('tags')">Manage tags…</DropdownMenuItem>
          </template>
        </DropdownMenuSubContent>
      </DropdownMenuSub>
    </DropdownMenuContent>
  </DropdownMenu>

  <button v-for="chip in chips" :key="chip.key" type="button" class="p-history__chip" :aria-label="`Remove filter ${chip.label}`" @click="chip.remove">
    {{ chip.label }}
    <PIcon name="close" :size="11" />
  </button>
</template>

<style scoped>
.p-history__filter {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  flex-shrink: 0;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-history__filter:hover,
.p-history__filter[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-history__set {
  margin-left: auto;
  font-weight: 400;
  color: var(--fg-faint);
}
</style>
