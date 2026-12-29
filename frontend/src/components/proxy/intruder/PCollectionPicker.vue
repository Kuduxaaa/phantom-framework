<script setup lang="ts">
/**
 * Pick a payload list of the workspace or the global library: a searchable
 * dropdown listing the user's own lists first, then the built-in starter
 * lists grouped by purpose. When the marked position's base value hints
 * at a kind of attack, the fitting built-in list is offered as a
 * one-click suggestion; it is never chosen on its own.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { PayloadCollection } from '@/api/payloadTypes'
import { payloadsApi } from '@/api/resources'
import { useIntruderStore } from '@/stores/intruder'
import { groupBuiltins, suggestedListRef } from '@/utils/payloads'

interface Props {
  disabled?: boolean
  hint?:     string
}

const props = withDefaults(defineProps<Props>(), {
  disabled: false,
  hint:     '',
})

const model = defineModel<number | null>({ required: true })

const intruder = useIntruderStore()

const collections = ref<PayloadCollection[]>([])
const search = ref<string>('')

const chosen = computed(() => collections.value.find((item) => item.id === model.value) ?? null)

const owned = computed(() => collections.value.filter((item) => !item.builtin))
const groups = computed(() => groupBuiltins(collections.value))

const suggestion = computed<PayloadCollection | null>(() => {
  const slug = suggestedListRef(props.hint ?? '')

  return slug ? collections.value.find((item) => item.builtin && item.source_ref === slug && item.id !== model.value) ?? null : null
})

function matches(item: PayloadCollection): boolean {
  const needle = search.value.trim().toLowerCase()

  return !needle || item.name.toLowerCase().includes(needle) || (item.description ?? '').toLowerCase().includes(needle)
}

const ownedShown = computed(() => owned.value.filter(matches))
const groupsShown = computed(() => groups.value.map((group) => ({ label: group.label, items: group.items.filter(matches) })).filter((group) => group.items.length > 0))
const empty = computed(() => !ownedShown.value.length && !groupsShown.value.length)

function choose(id: number): void {
  model.value = id
}

async function load(open: boolean): Promise<void> {
  if (open && !collections.value.length) {
    collections.value = await payloadsApi.collections({ builtin: 'include' }).catch(() => [])
  }
}

void load(true)
</script>

<template>
  <DropdownMenu @update:open="load">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-collection-pick" :disabled="disabled">
        <PIcon name="payload" :size="13" />
        <span>{{ chosen ? chosen.name : model ? `List #${model}` : 'Choose a payload list' }}</span>
        <b v-if="chosen">{{ chosen.item_count.toLocaleString() }}</b>
        <PIcon name="chevron-down" :size="12" />
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-80 max-h-96 overflow-y-auto">
      <input v-model="search" class="p-collection-pick__search" placeholder="Search lists" spellcheck="false" @keydown.stop />

      <template v-if="suggestion">
        <DropdownMenuLabel class="p-collection-pick__group">Suggested for this position</DropdownMenuLabel>
        <DropdownMenuItem class="p-collection-pick__suggest" @select="choose(suggestion!.id)">
          <PIcon name="star" :size="12" />
          <span class="p-collection-pick__name">{{ suggestion.name }}</span>
          <span class="p-collection-pick__meta">{{ suggestion.item_count.toLocaleString() }}</span>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
      </template>

      <template v-if="ownedShown.length">
        <DropdownMenuLabel class="p-collection-pick__group">Your lists</DropdownMenuLabel>
        <DropdownMenuItem v-for="item in ownedShown" :key="item.id" @select="choose(item.id)">
          <span class="p-collection-pick__name">{{ item.name }}</span>
          <span class="p-collection-pick__meta">{{ item.item_count.toLocaleString() }}</span>
        </DropdownMenuItem>
      </template>

      <template v-for="group in groupsShown" :key="group.label">
        <DropdownMenuLabel class="p-collection-pick__group">{{ group.label }}</DropdownMenuLabel>
        <DropdownMenuItem v-for="item in group.items" :key="item.id" @select="choose(item.id)">
          <span class="p-collection-pick__name">{{ item.name }}</span>
          <span class="p-collection-pick__meta">{{ item.item_count.toLocaleString() }}</span>
        </DropdownMenuItem>
      </template>

      <p v-if="empty" class="p-collection-pick__empty">No lists yet. Create one in Payloads, or pick a built-in list.</p>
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
  font-size: var(--t-base);
  color: var(--fg);
}

.p-collection-pick span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-collection-pick b {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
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
  font-size: var(--t-base);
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
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-collection-pick__empty {
  margin: 0;
  padding: 10px 12px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-collection-pick__group {
  font-size: var(--t-xs);
  font-weight: 500;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--fg-faint);
}

.p-collection-pick__suggest {
  gap: 6px;
  color: var(--fg);
}
</style>
