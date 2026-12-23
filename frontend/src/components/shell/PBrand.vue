<script setup lang="ts">
/**
 * Phantom's name at the top of the sidebar; it opens the overview. An
 * installation that already holds more than one workspace gets a menu to
 * move between them here; otherwise there is only the one.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { t } from '@/i18n'
import { useVaultsStore } from '@/stores/vaults'
import { OVERVIEW_PATH } from '@/utils/navItems'

const vaults = useVaultsStore()
</script>

<template>
  <DropdownMenu v-if="vaults.items.length > 1">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-brand" :title="t('shell.vaults.title')">
        <PToriiMark :size="16" />
        <span>{{ vaults.active?.name ?? 'Phantom' }}</span>
        <PIcon name="chevron-down" :size="12" />
      </button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="start" class="w-56">
      <DropdownMenuRadioGroup :model-value="String(vaults.activeId)" @update:model-value="(value) => vaults.setActive(Number(value))">
        <DropdownMenuRadioItem v-for="vault in vaults.items" :key="vault.id" :value="String(vault.id)">{{ vault.name }}</DropdownMenuRadioItem>
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>

  <RouterLink v-else :to="OVERVIEW_PATH" class="p-brand" :title="t('shell.channels.overview')">
    <PToriiMark :size="16" />
    <span>Phantom</span>
  </RouterLink>
</template>

<style scoped>
.p-brand {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 10px;
  height: 34px;
  padding: 0 9px;
  border-radius: var(--r-2);
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--fg);
}

.p-brand:hover,
.p-brand[data-state='open'] {
  background: var(--hover);
}

.p-brand:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-brand span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-brand > svg:last-child:not(:first-child) {
  flex-shrink: 0;
  color: var(--fg-faint);
}
</style>
