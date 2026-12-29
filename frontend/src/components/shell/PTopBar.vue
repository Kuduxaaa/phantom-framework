<script setup lang="ts">
/**
 * The page's top bar in a narrow window, where the sidebar
 * is folded into a drawer: the menu button opens that drawer, and the
 * two buttons on the right open search and the agent panel. The middle
 * names the page; on a page with a list of its own (scans, notes,
 * filters) the name is a button that unfolds that list below the bar.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useNavDrawer } from '@/composables/useNavDrawer'
import { usePageList } from '@/composables/usePageList'
import { useAgentPanel } from '@/composables/usePanels'
import { useShellPlace } from '@/composables/useShellPlace'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { PRIMARY, SETTINGS } from '@/utils/navItems'

const drawer = useNavDrawer()
const agentPanel = useAgentPanel()
const place = useShellPlace()
const ui = useUiStore()
const { open: listOpen, present } = usePageList()

const page = computed<string>(() => {
  if (place.group.value) {
    return place.group.value.label
  }

  const item = [...PRIMARY, SETTINGS].find((nav) => nav.id === place.view.value)

  return item?.id === 'workspace' ? t('shell.channels.overview') : (item?.label ?? '')
})

</script>

<template>
  <header class="p-topbar">
    <button
      type="button"
      class="p-topbar__button"
      :aria-label="drawer.open.value ? t('shell.rail.hideSidebar') : t('shell.rail.showSidebar')"
      :aria-expanded="drawer.open.value"
      aria-controls="p-app-nav"
      @click="drawer.toggle()"
    >
      <PIcon name="sidebar" :size="18" />
    </button>

    <button v-if="present" type="button" class="p-topbar__place is-list" :aria-expanded="listOpen" aria-controls="p-page-drop" :title="t('shell.sidebar.pageList')" @click="listOpen = !listOpen">
      <span class="p-topbar__page">{{ page }}</span>
      <PIcon name="chevron-down" :size="14" />
    </button>
    <div v-else class="p-topbar__place">
      <span class="p-topbar__page">{{ page }}</span>
    </div>

    <button type="button" class="p-topbar__button" :aria-label="t('shell.rail.palette')" @click="ui.openPalette()">
      <PIcon name="search" :size="17" />
    </button>
    <button
      v-if="place.view.value !== 'agent'"
      type="button"
      class="p-topbar__button"
      :class="{ 'is-on': !agentPanel.collapsed.value }"
      :aria-label="agentPanel.collapsed.value ? t('shell.rail.showAgent') : t('shell.rail.hideAgent')"
      :aria-pressed="!agentPanel.collapsed.value"
      @click="agentPanel.toggle()"
    >
      <PIcon name="inspector" :size="17" />
    </button>
  </header>
</template>

<style scoped>
.p-topbar {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 4px;
  position: relative;
  z-index: 1;
  height: 48px;
  padding: 0 6px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-topbar__button {
  width: 40px;
  height: 40px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-muted);
  transition: background var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-topbar__button:hover,
.p-topbar__button.is-on {
  background: var(--hover);
  color: var(--fg);
}

.p-topbar__button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-topbar__place {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 6px;
  height: 40px;
  padding: 0 4px;
  line-height: 1.2;
}

.p-topbar__place svg {
  flex-shrink: 0;
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-topbar__place[aria-expanded='true'] svg {
  transform: rotate(180deg);
}

.p-topbar__place:focus-visible {
  outline-offset: -2px;
}

.p-topbar__page {
  overflow: hidden;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

</style>
