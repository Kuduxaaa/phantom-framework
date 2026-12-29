<script setup lang="ts">
/**
 * The one navigation column of the app. From the top: Phantom's name
 * (`PBrand`) with Search and the fold button, New
 * conversation and New scan, the places used all day (Overview, Proxy, Targets and Findings), and
 * the entries pinned from More, and More itself (`PNavMore`), a menu with
 * every other page, naming the one that is open. A place made of several
 * pages lists them under its row: Targets always, until its arrow folds it,
 * which is remembered; Library while one is open, or when its arrow is
 * clicked. Below come the
 * conversations (`PConversationList`). The column is the same on every
 * page: a page's own list sits on the sheet (`PSecondaryNav`), or behind
 * the page's name in a narrow window. In Settings the sections
 * take the column over, with a way back (`PSettingsNav`).
 *
 * The dot at the end of the Proxy row is the proxy's state, and starts,
 * stops or moves capture into this workspace when clicked. The footer is a
 * row that opens the menu with
 * Settings, the theme and the shortcuts, beside notifications and the
 * agent panel. The row is marked while Diagnostics finds a problem.
 * Ctrl+B folds the column to a strip of icons (`PSidebarStrip`); the
 * edge of the sheet beside it resizes it. In a narrow window it is the navigation drawer.
 */

import { useLocalStorage } from '@vueuse/core'
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PResizeHandle from '@/components/atoms/PResizeHandle.vue'
import PNotifications from '@/components/molecules/PNotifications.vue'
import PUnfold from '@/components/molecules/PUnfold.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useArrowNavigation } from '@/composables/useArrowNavigation'
import { useGroupTab } from '@/composables/useGroupTab'
import { useNavDrawer } from '@/composables/useNavDrawer'
import { useNavPins } from '@/composables/useNavPins'
import { useAgentPanel, useSidebarPanel } from '@/composables/usePanels'
import { useShellPlace } from '@/composables/useShellPlace'
import { useTheme } from '@/composables/useTheme'
import { useViewport } from '@/composables/useViewport'
import { t } from '@/i18n'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useDiagnosticsStore } from '@/stores/diagnostics'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { channelSignals, shortCount } from '@/utils/channelSignals'
import { MAIN, MORE, SETTINGS, groupOf, holds, labelOf, type NavGroup, type NavItem } from '@/utils/navItems'
import { shortcutKeys } from '@/utils/shortcuts'
import PBrand from './PBrand.vue'
import PConversationList from './PConversationList.vue'
import PNavMore from './PNavMore.vue'
import PSettingsNav from './PSettingsNav.vue'
import PSidebarStrip from './PSidebarStrip.vue'

const route = useRoute()
const router = useRouter()
const ui = useUiStore()
const workspace = useWorkspaceStore()
const proxy = useProxyStore()
const diagnostics = useDiagnosticsStore()
const conversations = useAgentConversationsStore()
const composer = useAgentComposerStore()
const sidebar = useSidebarPanel()
const agentPanel = useAgentPanel()
const place = useShellPlace()
const pins = useNavPins()
const { pathOf } = useGroupTab()
const drawer = useNavDrawer()
const theme = useTheme()
const { narrow } = useViewport()

const folded = computed<boolean>(() => !narrow.value && sidebar.collapsed.value && !sidebar.dragging.value)
const drafting = computed<boolean>(() => place.view.value === 'agent' && conversations.activeId === null)

const paletteKey = shortcutKeys('palette')
const sidebarKey = shortcutKeys('sidebar')

const more = computed<NavItem | NavGroup | null>(() => MORE.find((item) => holds(item, place.view.value) && !pins.isPinned(item.id) && !('tabs' in item)) ?? null)

/**
 * The pages in reach: the main ones, the pinned ones, and the group that
 * is open even when it is not pinned.
 */
const entries = computed<(NavItem | NavGroup)[]>(() => {
  const group = groupOf(place.view.value)

  return [...MAIN, ...pins.pinned.value, ...(group && !MAIN.includes(group) && !pins.isPinned(group.id) ? [group] : [])]
})

const opened = ref<Record<string, boolean>>({})

const closed = useLocalStorage<string[]>('phantom.nav.closed', [])

function isOpen(item: NavItem | NavGroup): boolean {
  return 'tabs' in item && (MAIN.includes(item) ? !closed.value.includes(item.id) : opened.value[item.id] ?? holds(item, place.view.value))
}

function twist(group: NavGroup): void {
  if (!MAIN.includes(group)) {
    opened.value[group.id] = !isOpen(group)
  } else {
    closed.value = isOpen(group) ? [...closed.value, group.id] : closed.value.filter((id) => id !== group.id)
  }
}

/**
 * Leaving or entering a group lets the row of one outside the main places
 * open and close by itself again.
 */
watch(() => groupOf(place.view.value)?.id, () => {
  opened.value = {}
})

const signals = computed(() => channelSignals({ stats: workspace.current?.stats, capturing: proxy.capturingHere }))

const settingsLabel = computed<string>(() => (diagnostics.attention ? t('shell.rail.settingsAttention', { state: t(`settings.diagnostics.state.${diagnostics.attention}`) }) : SETTINGS.label))
const settingsTo = computed(() => (diagnostics.attention ? { path: SETTINGS.path, query: { section: 'diagnostics' } } : SETTINGS.path))

const THEMES = ['light', 'dark', 'system'] as const

const settling = computed<boolean>(() => place.view.value === 'settings')
const back = ref<string>('/agent')

watch(() => route.fullPath, () => {
  if (route.path !== '/settings') {
    back.value = route.fullPath
  }
}, { immediate: true })
const agentLabel = computed<string>(() => t(agentPanel.collapsed.value ? 'shell.rail.showAgent' : 'shell.rail.hideAgent'))

const proxyState = computed<'off' | 'here'>(() => (proxy.capturingHere ? 'here' : 'off'))

const proxyHint = computed<string>(() => {
  const status = proxy.status

  if (!status?.running) {
    return t('shell.rail.proxyOff')
  }

  return t('shell.rail.proxyHere', { address: `${status.host}:${status.port}` })
})

/**
 * Hide the column on a wide window, close the drawer on a narrow one.
 */
function hide(): void {
  if (narrow.value) {
    drawer.close()
  } else {
    sidebar.toggle()
  }
}

function startNew(): void {
  conversations.startNew()
  composer.focusTick += 1
  drawer.close()

  if (route.path !== '/agent') {
    void router.push('/agent')
  }
}

function startScan(): void {
  drawer.close()
  ui.open('scan')
}

/**
 * Start capture into the active workspace, stop it, or move it here.
 */
async function toggleProxy(): Promise<void> {
  try {
    await proxy.togglePause()
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(() => diagnostics.watchHealth())

const listRoot = ref<HTMLElement | null>(null)

useArrowNavigation(listRoot, 'a.p-side__row')
</script>

<template>
  <aside
    class="p-side"
    :class="{ 'is-folded': folded, 'is-dragging': sidebar.dragging.value, 'is-drawer': narrow }"
    :style="narrow ? undefined : { width: folded ? '48px' : `${sidebar.width.value}px` }"
    :aria-label="t('shell.sidebar.label')"
  >
    <PSidebarStrip v-if="folded" :signals="signals" @unfold="sidebar.toggle()" @start="startNew" />

    <PSettingsNav v-if="settling && !folded" :back="back" />

    <div v-show="!folded && !settling" class="p-side__full">
      <header class="p-side__head">
        <PBrand />
        <button type="button" class="p-side__tool" :aria-label="t('shell.rail.palette')" :title="`${t('shell.rail.palette')} (${paletteKey})`" @click="ui.openPalette()">
          <PIcon name="search" :size="16" />
        </button>
        <button type="button" class="p-side__tool" :aria-label="t('shell.rail.hideSidebar')" :title="`${t('shell.rail.hideSidebar')} (${sidebarKey})`" @click="hide">
          <PIcon name="sidebar" :size="16" />
        </button>
      </header>

      <nav ref="listRoot" class="p-side__body" :aria-label="t('shell.nav.label')">
        <button type="button" class="p-side__row" :class="{ 'is-active': drafting }" @click="startNew">
          <PIcon name="compose" :size="16" />
          <span class="p-side__label">{{ t('agent.sidebar.newConversation') }}</span>
        </button>
        <button type="button" class="p-side__row is-last" @click="startScan">
          <PIcon name="play" :size="16" />
          <span class="p-side__label">{{ t('shell.sidebar.newScan') }}</span>
        </button>
        <div v-for="item in entries" :key="item.id" class="p-side__entry">
          <RouterLink
            :to="pathOf(item)"
            class="p-side__row"
            :class="{ 'is-active': holds(item, place.view.value) && !isOpen(item), 'has-end': 'tabs' in item || item.id === 'proxy' }"
            :aria-current="holds(item, place.view.value) && !isOpen(item) ? 'page' : undefined"
          >
            <PIcon :name="item.icon" :size="16" />
            <span class="p-side__label">{{ labelOf(item) }}</span>
            <span v-if="signals[item.id] && item.id !== 'proxy'" class="p-side__signal">
              <span v-if="signals[item.id]?.live" class="p-side__live"><span class="sr-only">{{ t('shell.channels.live') }}</span></span>
              <template v-if="signals[item.id]?.count !== undefined">{{ shortCount(signals[item.id]?.count ?? 0) }}</template>
            </span>
          </RouterLink>
          <Tooltip v-if="item.id === 'proxy'">
            <TooltipTrigger as-child>
              <button type="button" role="switch" class="p-side__twist p-side__capture" :class="`is-${proxyState}`" :aria-checked="proxyState === 'here'" :aria-label="proxyHint" @click="toggleProxy">
                <span class="p-side__state" />
                <PIcon name="power" :size="14" />
              </button>
            </TooltipTrigger>
            <TooltipContent side="right">{{ proxyHint }}</TooltipContent>
          </Tooltip>
          <button v-if="'tabs' in item" type="button" class="p-side__twist" :class="{ 'is-open': isOpen(item) }" :aria-expanded="isOpen(item)" :aria-label="t('shell.sidebar.pagesOf', { name: labelOf(item) })" @click="twist(item)">
            <PIcon name="chevron-right" :size="12" />
          </button>
          <PUnfold v-if="'tabs' in item" :open="isOpen(item)">
            <div class="p-side__sub">
              <RouterLink v-for="tab in item.tabs" :key="tab.id" :to="tab.path" class="p-side__row" :class="{ 'is-active': tab.id === place.view.value }" :aria-current="tab.id === place.view.value ? 'page' : undefined">
                <span class="p-side__label">{{ tab.label }}</span>
              </RouterLink>
            </div>
          </PUnfold>
        </div>

        <PNavMore :signals="signals" :side="narrow ? 'bottom' : 'right'">
          <button type="button" class="p-side__row" :class="{ 'is-active': more }">
            <PIcon name="more" :size="16" />
            <span class="p-side__label">{{ t('shell.sidebar.more') }}</span>
            <span v-if="more" class="p-side__signal">{{ labelOf(more) }}</span>
            <PIcon name="chevron-right" :size="12" class="p-side__chev" />
          </button>
        </PNavMore>

        <PConversationList />
      </nav>

      <footer class="p-side__foot">
        <div class="p-side__tools">
          <DropdownMenu>
            <DropdownMenuTrigger as-child>
              <button type="button" class="p-side__row" :aria-label="settingsLabel" :title="settingsLabel">
                <span class="p-side__gear">
                  <PIcon :name="SETTINGS.icon" :size="16" />
                  <span v-if="diagnostics.attention" class="p-side__mark" :class="`is-${diagnostics.attention}`" />
                </span>
                <span class="p-side__label">{{ SETTINGS.label }}</span>
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent side="top" align="start" :side-offset="6" class="w-56">
              <DropdownMenuItem @select="router.push(settingsTo)"><PIcon :name="SETTINGS.icon" :size="15" />{{ SETTINGS.label }}</DropdownMenuItem>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger><PIcon name="sun" :size="15" />{{ t('shell.sidebar.appearance') }}</DropdownMenuSubTrigger>
                <DropdownMenuSubContent class="w-48">
                  <DropdownMenuRadioGroup :model-value="theme.preference.value" @update:model-value="(value) => theme.setTheme(value as typeof THEMES[number])">
                    <DropdownMenuRadioItem v-for="value in THEMES" :key="value" :value="value">{{ t(`shell.sidebar.${value}`) }}</DropdownMenuRadioItem>
                  </DropdownMenuRadioGroup>
                </DropdownMenuSubContent>
              </DropdownMenuSub>
              <DropdownMenuItem @select="ui.open('shortcuts')"><PIcon name="command" :size="15" />{{ t('shell.sidebar.shortcuts') }}</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <PNotifications />
          <button
            v-if="place.view.value !== 'agent' && !narrow"
            type="button"
            class="p-side__tool"
            :class="{ 'is-on': !agentPanel.collapsed.value }"
            :aria-label="agentLabel"
            :title="`${agentLabel} (${shortcutKeys('agent')})`"
            :aria-pressed="!agentPanel.collapsed.value"
            @click="agentPanel.toggle()"
          >
            <PIcon name="inspector" :size="16" />
          </button>
        </div>
      </footer>
    </div>

    <PResizeHandle v-if="!narrow" :panel="sidebar" edge="end" :label="sidebar.collapsed.value ? t('shell.sidebar.dragToShow') : t('shell.sidebar.resize')" />
  </aside>
</template>

<style scoped>
.p-side {
  position: relative;
  flex-shrink: 0;
  display: flex;
  min-height: 0;
  background: var(--bg);
  transition: width 260ms var(--ease-out);
}

.p-side.is-drawer {
  width: min(300px, calc(100vw - 48px));
}

.p-side.is-dragging {
  transition: none;
}

.p-side > :deep(.p-resize-handle)::after {
  top: 24px;
  bottom: 24px;
}

.p-side > :deep(.p-resize-handle) {
  right: -12px;
}

.p-side__full {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.p-side__head {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 10px 8px 10px 8px;
}

.p-side__body {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 0 8px 16px;
}

.p-side__row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: var(--nav-row);
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  text-align: left;
  color: var(--fg-muted);
  transition:
    background-color var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease);
}

.p-side__row > svg {
  flex-shrink: 0;
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease);
}

.p-side__row:hover > svg:first-child,
.p-side__row.is-active > svg:first-child {
  color: var(--fg);
}

.p-side__row.is-last {
  margin-bottom: 12px;
}

.p-side__gear {
  position: relative;
  display: inline-flex;
  color: var(--fg-faint);
}

.p-side__row:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-side__row.is-active {
  background: var(--selected);
  color: var(--fg);
}

.p-side__row:focus-visible,
.p-side__twist:focus-visible,
.p-side__tool:focus-visible {
  outline-offset: -2px;
}

.p-side__label {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-side__chev {
  color: var(--fg-faint);
}

.p-side__entry {
  position: relative;
}

.p-side__row.has-end {
  padding-right: 34px;
}

.p-side__twist {
  position: absolute;
  top: calc((var(--nav-row) - 22px) / 2);
  right: 4px;
  width: 22px;
  height: 22px;
  display: grid;
  place-items: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
}

.p-side__twist:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-side__twist:not(.p-side__capture) > svg {
  transition: transform 160ms var(--ease-out);
}

.p-side__twist.is-open > svg {
  transform: rotate(90deg);
}

.p-side__sub {
  position: relative;
  padding: 1px 0 4px 24px;
}

.p-side__sub::before {
  content: '';
  position: absolute;
  top: 4px;
  bottom: 6px;
  left: 15.5px;
  width: 1px;
  background: var(--line-strong);
}

.p-side__sub .p-side__row {
  height: calc(var(--nav-row) - 2px);
}

.p-side__sub .p-side__row:hover,
.p-side__sub .p-side__row.is-active {
  color: var(--fg);
}

.p-side__signal {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-sm);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-side__live,
.p-side__state {
  width: 7px;
  height: 7px;
  flex-shrink: 0;
  border-radius: 50%;
  background: var(--ok);
}

.p-side__foot {
  flex-shrink: 0;
  padding: 8px;
}

.p-side__capture > svg {
  display: none;
}

.p-side__capture:hover > svg,
.p-side__capture:focus-visible > svg {
  display: block;
}

.p-side__capture:hover > .p-side__state,
.p-side__capture:focus-visible > .p-side__state {
  display: none;
}

.p-side__capture.is-off > .p-side__state {
  background: transparent;
  box-shadow: inset 0 0 0 1.5px var(--fg-faint);
}

.p-side__tools {
  display: flex;
  align-items: center;
  gap: 2px;
}

.p-side__tool {
  position: relative;
  width: 30px;
  height: 30px;
  flex-shrink: 0;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
  transition:
    background-color var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease);
}

.p-side__tool:hover,
.p-side__tool.is-on {
  background: var(--hover);
  color: var(--fg);
}

.p-side__mark {
  position: absolute;
  top: -2px;
  right: -3px;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--warn);
  box-shadow: 0 0 0 2px var(--bg);
}

.p-side__mark.is-fail {
  background: var(--err);
}
</style>
