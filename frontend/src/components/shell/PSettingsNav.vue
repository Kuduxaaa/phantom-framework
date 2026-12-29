<script setup lang="ts">
/**
 * The sidebar while Settings is open: the way back to where the user
 * was, a filter over the sections, and the sections in their groups.
 * The proxy's own settings live in the Proxy module; its row goes there.
 */

import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import type { IconName } from '@/components/icons/icon-paths'
import { t } from '@/i18n'
import { SECTIONS, type SettingsGroup, type SettingsSection, placeOf, queryOf } from '@/utils/settingsSections'

interface Props {
  back: string
}

defineProps<Props>()

interface Row {
  key:   string
  label: string
  sub:   string
  icon:  IconName
  group: SettingsGroup
  to:    { path: string; query: Record<string, string> }
}

const route = useRoute()
const router = useRouter()

const search = ref<string>('')

const place = computed(() => placeOf(route.query))

const rows = computed<Row[]>(() => [
  ...SECTIONS.map((item) => ({ key: item.key, label: item.label, sub: item.sub, icon: item.icon, group: item.group, to: { path: '/settings', query: queryOf(item.key as SettingsSection) } })),
  { key: 'proxy', label: t('settings.sections.proxy'), sub: t('settings.sections.proxySub'), icon: 'proxy', group: 'general', to: { path: '/proxy', query: { tool: 'settings' } } },
])

const groups = computed(() => {
  const query = search.value.trim().toLowerCase()
  const found = rows.value.filter((row) => !query || `${row.label} ${row.sub}`.toLowerCase().includes(query))

  return [
    { key: 'general',  label: t('settings.groups.general'),  rows: found.filter((row) => row.group === 'general') },
    { key: 'advanced', label: t('settings.groups.advanced'), rows: found.filter((row) => row.group === 'advanced') },
  ].filter((group) => group.rows.length)
})
</script>

<template>
  <div class="p-settings-nav">
    <button type="button" class="p-settings-nav__row is-back" @click="router.push(back)">
      <PIcon name="arrow-right" :size="16" />
      {{ t('settings.back') }}
    </button>

    <PSearchInput v-model="search" class="p-settings-nav__find" :placeholder="t('shell.sidebar.find')" />

    <nav :aria-label="t('settings.nav')">
      <template v-for="group in groups" :key="group.key">
        <h2>{{ group.label }}</h2>
        <RouterLink
          v-for="row in group.rows"
          :key="row.key"
          :to="row.to"
          class="p-settings-nav__row"
          :class="{ 'is-active': place.section === row.key }"
          :aria-current="place.section === row.key ? 'page' : undefined"
          :title="row.sub"
        >
          <PIcon :name="row.icon" :size="16" />
          <span>{{ row.label }}</span>
        </RouterLink>
      </template>
    </nav>
  </div>
</template>

<style scoped>
.p-settings-nav {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 10px 8px 16px;
}

.p-settings-nav__find {
  margin: 10px 0 4px;
}

.p-settings-nav h2 {
  margin: 0;
  padding: 18px 8px 6px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-settings-nav__row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: var(--nav-row);
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
  transition:
    background-color var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease);
}

.p-settings-nav__row > svg {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-settings-nav__row:hover,
.p-settings-nav__row.is-active,
.p-settings-nav__row:hover > svg,
.p-settings-nav__row.is-active > svg {
  color: var(--fg);
}

.p-settings-nav__row span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-settings-nav__row:hover {
  background: var(--hover);
}

.p-settings-nav__row.is-active {
  background: var(--selected);
}

.p-settings-nav__row:focus-visible {
  outline-offset: -2px;
}

.p-settings-nav__row.is-back svg {
  transform: rotate(180deg);
}
</style>
