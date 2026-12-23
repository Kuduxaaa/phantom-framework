<script setup lang="ts">
/**
 * The sidebar folded to a strip of icons. Nothing disappears: Phantom's
 * mark on top (which turns into the button that unfolds the column),
 * New conversation, Search, the pages always in reach with the pinned
 * ones, More, and the latest conversations behind one button. A double
 * click on the empty part unfolds the column too.
 */

import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import PNotifications from '@/components/molecules/PNotifications.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useGroupTab } from '@/composables/useGroupTab'
import { useNavPins } from '@/composables/useNavPins'
import { useShellPlace } from '@/composables/useShellPlace'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useUiStore } from '@/stores/ui'
import type { ChannelSignal } from '@/utils/channelSignals'
import { MAIN, SETTINGS, holds, labelOf } from '@/utils/navItems'
import { shortcutKeys } from '@/utils/shortcuts'
import PNavMore from './PNavMore.vue'

interface Props {
  signals: Record<string, ChannelSignal | undefined>
  proxy:   { state: string; label: string }
}

defineProps<Props>()

const emit = defineEmits<{ unfold: []; start: []; proxy: [] }>()

const LATEST = 12

const route = useRoute()
const router = useRouter()
const ui = useUiStore()
const place = useShellPlace()
const pins = useNavPins()
const conversations = useAgentConversationsStore()
const { pathOf } = useGroupTab()

const entries = computed(() => [...MAIN, ...pins.pinned.value])
const elsewhere = computed<boolean>(() => place.view.value !== 'agent' && place.view.value !== 'settings' && !entries.value.some((item) => holds(item, place.view.value)))
const latest = computed(() => [...conversations.pinned, ...conversations.recent].slice(0, LATEST))

function open(id: number): void {
  conversations.select(id)

  if (route.path !== '/agent') {
    void router.push('/agent')
  }
}
</script>

<template>
  <div class="p-strip" :title="t('shell.sidebar.unfoldHint')" @dblclick.self="emit('unfold')">
    <button type="button" class="p-strip__tool p-strip__brand" :aria-label="t('shell.rail.showSidebar')" :title="`${t('shell.rail.showSidebar')} (${shortcutKeys('sidebar')})`" @click="emit('unfold')">
      <PToriiMark :size="18" />
      <PIcon name="sidebar" :size="16" />
    </button>
    <button type="button" class="p-strip__tool" :aria-label="t('agent.sidebar.newConversation')" :title="t('agent.sidebar.newConversation')" @click="emit('start')"><PIcon name="compose" :size="16" /></button>
    <button type="button" class="p-strip__tool" :aria-label="t('shell.rail.palette')" :title="`${t('shell.rail.palette')} (${shortcutKeys('palette')})`" @click="ui.openPalette()"><PIcon name="search" :size="16" /></button>

    <RouterLink
      v-for="item in entries"
      :key="item.id"
      :to="pathOf(item)"
      class="p-strip__tool"
      :class="{ 'is-on': holds(item, place.view.value) }"
      :aria-label="labelOf(item)"
      :aria-current="holds(item, place.view.value) ? 'page' : undefined"
      :title="labelOf(item)"
    >
      <PIcon :name="item.icon" :size="16" />
      <span v-if="signals[item.id]?.live" class="p-strip__live" />
    </RouterLink>

    <PNavMore :signals="signals">
      <button type="button" class="p-strip__tool" :class="{ 'is-on': elsewhere }" :aria-label="t('shell.sidebar.more')" :title="t('shell.sidebar.more')"><PIcon name="more" :size="16" /></button>
    </PNavMore>

    <DropdownMenu>
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-strip__tool" :aria-label="t('shell.sidebar.conversations')" :title="t('shell.sidebar.conversations')"><PIcon name="comment" :size="16" /></button>
      </DropdownMenuTrigger>
      <DropdownMenuContent side="right" align="start" :side-offset="8" class="w-72">
        <DropdownMenuLabel>{{ t('shell.sidebar.conversations') }}</DropdownMenuLabel>
        <DropdownMenuItem v-for="item in latest" :key="item.id" @select="open(item.id)"><span class="p-strip__title">{{ item.title }}</span></DropdownMenuItem>
        <p v-if="!latest.length" class="p-strip__none">{{ t('agent.sidebar.noneYet') }}</p>
      </DropdownMenuContent>
    </DropdownMenu>

    <span class="p-strip__space" @dblclick="emit('unfold')" />

    <button type="button" class="p-strip__tool" :aria-label="proxy.label" :title="proxy.label" @click="emit('proxy')"><span class="p-strip__state" :class="`is-${proxy.state}`" /></button>
    <PNotifications />
    <RouterLink :to="SETTINGS.path" class="p-strip__tool" :class="{ 'is-on': place.view.value === 'settings' }" :aria-label="SETTINGS.label" :title="SETTINGS.label"><PIcon :name="SETTINGS.icon" :size="16" /></RouterLink>
  </div>
</template>

<style scoped>
.p-strip {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  width: 52px;
  padding: 12px 0;
  overflow: hidden auto;
  scrollbar-width: none;
}

.p-strip__tool {
  position: relative;
  width: 36px;
  height: 36px;
  flex-shrink: 0;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-strip__tool:hover,
.p-strip__tool[data-state='open'] {
  background: var(--hover);
  color: var(--fg);
}

.p-strip__tool.is-on {
  background: var(--selected);
  color: var(--fg);
}

.p-strip__tool:focus-visible {
  outline-offset: -2px;
}

.p-strip__brand {
  margin-bottom: 4px;
  color: var(--fg);
}

.p-strip__brand > * {
  grid-area: 1 / 1;
  transition: opacity var(--dur-fast) var(--ease);
}

.p-strip__brand > :last-child,
.p-strip__brand:hover > :first-child,
.p-strip__brand:focus-visible > :first-child {
  opacity: 0;
}

.p-strip__brand:hover > :last-child,
.p-strip__brand:focus-visible > :last-child {
  opacity: 1;
}

.p-strip__live,
.p-strip__state {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--ok);
}

.p-strip__live {
  position: absolute;
  top: 7px;
  right: 7px;
}

.p-strip__state.is-off {
  background: var(--fg-faint);
}

.p-strip__state.is-other {
  background: var(--warn);
}

.p-strip__space {
  flex: 1;
  width: 100%;
  min-height: 12px;
}

.p-strip__title {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-strip__none {
  margin: 0;
  padding: 6px 8px 8px;
  font-size: 13px;
  color: var(--fg-faint);
}
</style>
