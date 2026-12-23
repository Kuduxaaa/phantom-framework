<script setup lang="ts">
/**
 * The tabs of a group of modules (Targets: added and discovered; Library:
 * signatures, skills and payloads), at the top of the page's list. Each
 * is a link to its module, and the open one is remembered for next time.
 */

import { watch } from 'vue'
import { useGroupTab } from '@/composables/useGroupTab'
import type { NavGroup } from '@/utils/navItems'

interface Props {
  group: NavGroup
  view:  string
}

const props = defineProps<Props>()

const { remember } = useGroupTab()

watch(() => props.view, (view) => {
  if (props.group.tabs.some((tab) => tab.id === view)) {
    remember(props.group, view)
  }
}, { immediate: true })
</script>

<template>
  <nav class="p-group-tabs" :aria-label="group.label">
    <RouterLink v-for="tab in group.tabs" :key="tab.id" :to="tab.path" :class="{ 'is-active': tab.id === view }" :aria-current="tab.id === view ? 'page' : undefined">{{ tab.label }}</RouterLink>
  </nav>
</template>

<style scoped>
.p-group-tabs {
  display: flex;
  gap: 2px;
  margin-bottom: 12px;
  padding: 2px;
  border-radius: var(--r-2);
  background: var(--hover);
}

.p-group-tabs a {
  flex: 1 1 auto;
  height: 26px;
  display: grid;
  place-items: center;
  padding: 0 6px;
  border-radius: calc(var(--r-2) - 2px);
  font-size: 12px;
  color: var(--fg-subtle);
  text-decoration: none;
  white-space: nowrap;
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-group-tabs a:hover,
.p-group-tabs a.is-active {
  color: var(--fg);
}

.p-group-tabs a.is-active {
  background: var(--surface);
  box-shadow: 0 0 0 1px var(--edge);
}

.p-group-tabs a:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -1px;
}
</style>
