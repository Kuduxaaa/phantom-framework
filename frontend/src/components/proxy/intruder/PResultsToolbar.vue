<script setup lang="ts">
/**
 * Filters of the results (status codes, matched only, errors only,
 * payload search), all applied by the backend, and the export menu:
 * CSV or JSON lines, masked always, as captured only when the export
 * policy allows it. The `layout` slot holds the detail layout switch.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { AttackResultsState } from '@/composables/useAttackResults'
import type { ResultActions } from '@/composables/useResultActions'
import { wrongStatuses } from '@/utils/intruderQuery'

interface Props {
  state:   AttackResultsState
  actions: ResultActions
}

const props = defineProps<Props>()

const wrong = computed<string[]>(() => wrongStatuses(props.state.filters.value.status))

function exportAs(format: 'csv' | 'jsonl', reveal: boolean): void {
  void props.actions.exportResults(format, props.state.query.value, reveal)
}
</script>

<template>
  <div class="p-results-bar">
    <input v-model.trim="state.filters.value.search" class="p-results-bar__search" placeholder="Search payloads" spellcheck="false" aria-label="Search payloads" />
    <input v-model.trim="state.filters.value.status" class="p-results-bar__status" placeholder="Status, e.g. 200" spellcheck="false" aria-label="Status codes" :aria-invalid="wrong.length > 0 || undefined" />
    <span v-if="wrong.length" class="p-results-bar__wrong" role="alert">{{ wrong[0] }} is not a status code</span>

    <button type="button" class="p-results-bar__toggle" :class="{ 'is-on': state.filters.value.matched }" :aria-pressed="state.filters.value.matched" @click="state.filters.value.matched = !state.filters.value.matched">Matched</button>
    <button type="button" class="p-results-bar__toggle" :class="{ 'is-on': state.filters.value.errors }" :aria-pressed="state.filters.value.errors" @click="state.filters.value.errors = !state.filters.value.errors">Errors</button>
    <button v-if="state.original.value" type="button" class="p-results-bar__toggle" :class="{ 'is-on': state.sort.value === 'distance' }" :aria-pressed="state.sort.value === 'distance'" title="Sort by how different each response is from the Original" @click="state.sortBy('distance')">Most different</button>

    <span class="p-results-bar__count">{{ state.rows.value.length.toLocaleString() }}{{ state.cursor.value ? '+' : '' }} shown</span>

    <slot name="layout" />

    <DropdownMenu @update:open="(open: boolean) => open && actions.loadPolicy()">
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-results-bar__export" :disabled="actions.exporting.value"><PIcon name="download" :size="13" /> Export</button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" :side-offset="6" class="w-56">
        <DropdownMenuLabel>Results matching the filters</DropdownMenuLabel>
        <DropdownMenuItem @select="exportAs('csv', false)">CSV, secrets masked</DropdownMenuItem>
        <DropdownMenuItem @select="exportAs('jsonl', false)">JSON lines, secrets masked</DropdownMenuItem>
        <template v-if="actions.canReveal.value">
          <DropdownMenuItem @select="exportAs('csv', true)">CSV, as captured</DropdownMenuItem>
          <DropdownMenuItem @select="exportAs('jsonl', true)">JSON lines, as captured</DropdownMenuItem>
        </template>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>
</template>

<style scoped>
.p-results-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-results-bar input {
  height: 30px;
  padding: 0 10px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-results-bar__search {
  flex: 1;
  min-width: 120px;
  max-width: 280px;
}

.p-results-bar__status {
  width: 150px;
  font-family: var(--font-mono);
}

.p-results-bar__status[aria-invalid='true'] {
  box-shadow: inset 0 0 0 1px var(--err);
}

.p-results-bar__wrong {
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
  color: var(--err);
}

.p-results-bar__toggle,
.p-results-bar__export {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 30px;
  padding: 0 11px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-subtle);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-results-bar__toggle.is-on {
  color: var(--fg);
  background: var(--accent-soft);
  box-shadow: none;
}

.p-results-bar__toggle:hover,
.p-results-bar__export:hover {
  color: var(--fg);
}

.p-results-bar__count {
  margin-left: auto;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
