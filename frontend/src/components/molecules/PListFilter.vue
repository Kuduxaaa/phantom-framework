<script setup lang="ts">
/**
 * The search field above a page's list, with its filter folded into one
 * button at the end of the field. The choice in use is said in a line
 * below, with a cross that clears it; while everything is shown there
 * is nothing but the field. The first choice is the one that shows
 * everything.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { t } from '@/i18n'

export interface FilterChoice {
  value:  string
  label:  string
  count?: number
}

interface Props {
  choices?:     FilterChoice[]
  placeholder?: string
}

const props = withDefaults(defineProps<Props>(), { choices: () => [], placeholder: '' })

const query = defineModel<string>('query', { required: true })
const filter = defineModel<string>('filter', { default: '' })

const everything = computed<string>(() => props.choices[0]?.value ?? '')
const current = computed<FilterChoice | null>(() => props.choices.find((item) => item.value === filter.value && item.value !== everything.value) ?? null)
</script>

<template>
  <div class="p-list-filter">
    <div class="p-list-filter__field">
      <PSearchInput v-model="query" :placeholder="placeholder" />

      <DropdownMenu v-if="choices.length > 1">
        <DropdownMenuTrigger as-child>
          <button type="button" class="p-list-filter__button" :class="{ 'is-on': current }" :aria-label="t('shell.list.filter')" :title="t('shell.list.filter')"><PIcon name="filter" :size="13" /></button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" class="w-48">
          <DropdownMenuRadioGroup v-model="filter">
            <DropdownMenuRadioItem v-for="item in choices" :key="item.value" :value="item.value">
              <span class="p-list-filter__label">{{ item.label }}</span>
              <span v-if="item.count !== undefined" class="p-list-filter__count">{{ item.count }}</span>
            </DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </div>

    <button v-if="current" type="button" class="p-list-filter__current" :title="t('shell.list.clear')" @click="filter = everything">
      {{ current.label }}
      <PIcon name="close" :size="11" />
    </button>
  </div>
</template>

<style scoped>
.p-list-filter {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  padding-bottom: 10px;
}

.p-list-filter__field {
  position: relative;
  width: 100%;
}

.p-list-filter__field:has(.p-list-filter__button) :deep(.p-search-input) {
  padding-right: 34px;
}

.p-list-filter__button {
  position: absolute;
  top: 3px;
  right: 3px;
  width: 26px;
  height: 24px;
  display: grid;
  place-items: center;
  border-radius: calc(var(--r-2) - 2px);
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-list-filter__button:hover,
.p-list-filter__button[data-state='open'],
.p-list-filter__button.is-on {
  background: var(--hover);
  color: var(--fg);
}

.p-list-filter__label {
  flex: 1;
}

.p-list-filter__count {
  font-size: var(--t-sm);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-list-filter__current {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-1);
  background: var(--hover);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-list-filter__current svg {
  color: var(--fg-faint);
}
</style>
