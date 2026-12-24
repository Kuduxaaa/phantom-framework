<script setup lang="ts">
/**
 * One row over the findings: search, the severities there are as toggles
 * with their counts, and status and assignee as menus. Only choices that
 * would show something are offered.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'

export interface FilterOption {
  value: string
  label: string
  count: number
}

interface Props {
  severities: FilterOption[]
  statuses:   FilterOption[]
  assignees:  FilterOption[]
}

const props = defineProps<Props>()

const query = defineModel<string>('query', { required: true })
const severity = defineModel<string>('severity', { required: true })
const status = defineModel<string>('status', { required: true })
const assignee = defineModel<string>('assignee', { required: true })

const menus = computed(() => [
  { key: 'status', label: 'Status', model: status, options: props.statuses },
  { key: 'assignee', label: 'Assignee', model: assignee, options: props.assignees },
].filter((menu) => menu.options.length > 2 || menu.model.value !== 'all'))
</script>

<template>
  <div class="p-ffilters">
    <PSearchInput v-model="query" class="p-ffilters__search" placeholder="Search title, URL, CWE" />

    <div v-if="severities.length > 1 || severity !== 'all'" class="p-ffilters__sev" role="group" aria-label="Severity">
      <button v-for="item in severities" :key="item.value" type="button" :aria-pressed="severity === item.value" @click="severity = severity === item.value ? 'all' : item.value">
        <i :style="{ background: `var(--sev-${item.value})` }" aria-hidden="true" />
        {{ item.label }} <span>{{ item.count }}</span>
      </button>
    </div>

    <DropdownMenu v-for="menu in menus" :key="menu.key">
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-ffilters__menu" :class="{ 'is-on': menu.model.value !== 'all' }">
          {{ menu.model.value === 'all' ? menu.label : menu.options.find((option) => option.value === menu.model.value)?.label ?? menu.model.value }}
          <PIcon name="chevron-down" :size="12" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" class="w-52">
        <DropdownMenuRadioGroup :model-value="menu.model.value" @update:model-value="(value) => (menu.model.value = String(value))">
          <DropdownMenuRadioItem v-for="option in menu.options" :key="option.value" :value="option.value">
            <span class="p-ffilters__label">{{ option.label }}</span>
            <span class="p-ffilters__count">{{ option.count }}</span>
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>
</template>

<style scoped>
.p-ffilters {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.p-ffilters__search {
  flex: 1 1 220px;
  max-width: 360px;
  margin-right: auto;
}

.p-ffilters__sev {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.p-ffilters__sev button,
.p-ffilters__menu {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 30px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: 13px;
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-ffilters__sev i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
}

.p-ffilters__sev span,
.p-ffilters__count {
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-ffilters__sev button:hover,
.p-ffilters__menu:hover,
.p-ffilters__menu[data-state='open'] {
  background: var(--hover);
  color: var(--fg);
}

.p-ffilters__sev [aria-pressed='true'],
.p-ffilters__menu.is-on {
  background: var(--active);
  color: var(--fg);
}

.p-ffilters__label {
  flex: 1;
}
</style>
