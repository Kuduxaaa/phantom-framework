<script setup lang="ts">
/**
 * Top-level application chrome: one sidebar (`PSidebar`), the page's
 * own list when it has one, the routed page on its sheet, global command palette, dialogs and toasts.
 *
 * Connects the realtime channel, publishes this window's workspace
 * context, carries out what agents ask this window to show
 * (`useAgentUiActions`) and loads the workspace on start; a page is shown
 * once the workspace is there, so what it loads on opening is never
 * skipped. When the backend cannot be
 * reached it says so instead of showing an empty app. Ctrl/Cmd+K toggles
 * the palette, Ctrl/Cmd+B the sidebar, Ctrl/Cmd+. the agent panel (Ctrl+J would open the browser's downloads) (on
 * every page but the Agent page, which shows the same conversation);
 * it tells the panels which page hosts the agent panel, so the sidebar
 * only yields to a panel that is on screen (`usePanels`).
 * In a narrow window the sidebar becomes a
 * drawer (`useNavDrawer`), opened from the page's top bar or Ctrl/Cmd+B
 * and closed by its backdrop, Escape or going to another page. The
 * page's own list unfolds from the page's name in that bar instead
 * (`#p-page-drop`), and folds again once something in it is picked.
 * Escape closes the palette, the drawer or the finding inspector. A "Skip to content"
 * link, the first stop of Tab, moves focus to the page (`#main`).
 */
import { computed, onBeforeUnmount, onMounted, watch } from 'vue'
import { MotionConfig } from 'motion-v'
import { RouterView, useRoute } from 'vue-router'
import { realtime } from '@/api/realtime'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import { TooltipProvider } from '@/components/ui/tooltip'
import PPageWait from '@/components/shell/PPageWait.vue'
import PSidebar from '@/components/shell/PSidebar.vue'
import PCommandPalette from '@/components/organisms/PCommandPalette.vue'
import PToastStack from '@/components/organisms/PToastStack.vue'
import PNewTargetModal from '@/components/organisms/PNewTargetModal.vue'
import PNewScanModal from '@/components/organisms/PNewScanModal.vue'
import PRerunScanModal from '@/components/scans/PRerunScanModal.vue'
import type { ScanRecord } from '@/types'
import PNewFindingModal from '@/components/organisms/PNewFindingModal.vue'
import PLinkToFindingModal from '@/components/findings/PLinkToFindingModal.vue'
import PExportReview from '@/components/molecules/PExportReview.vue'
import { useExportReviewStore } from '@/stores/exportReview'
import PNewSignatureModal from '@/components/organisms/PNewSignatureModal.vue'
import PSourceCheckModal from '@/components/targets/PSourceCheckModal.vue'
import PTagManager from '@/components/annotations/PTagManager.vue'
import PShortcutsSheet from '@/components/organisms/PShortcutsSheet.vue'
import PHaltBanner from '@/components/organisms/PHaltBanner.vue'
import { useSafetyStore } from '@/stores/safety'
import PAgentPanel from '@/components/agent/PAgentPanel.vue'
import { useBountyStore } from '@/stores/bounty'
import { useFindingsStore } from '@/stores/findings'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { useKeybinding } from '@/composables/useKeybinding'
import { usePageList } from '@/composables/usePageList'
import { useAgentPanel, useSidebarPanel } from '@/composables/usePanels'
import { useNavDrawer } from '@/composables/useNavDrawer'
import { useViewport } from '@/composables/useViewport'
import { useAgentUiActions } from '@/composables/useAgentUiActions'
import { t } from '@/i18n'
import { useWorkspaceContextPublisher } from '@/composables/useWorkspaceContext'
import { useNavChords } from '@/composables/useNavChords'

const ui = useUiStore()
const workspace = useWorkspaceStore()
const findings = useFindingsStore()
const proxy = useProxyStore()
const sidebar = useSidebarPanel()
const agentPanel = useAgentPanel()
const safety = useSafetyStore()
const bounty = useBountyStore()
const route = useRoute()
const drawer = useNavDrawer()
const { narrow } = useViewport()
const { open: listOpen } = usePageList()

watch(() => route.fullPath, () => {
  drawer.close()
  listOpen.value = false
})
watch(() => route.path, (to, from) => {
  if (/^\/targets/.test(from)) {
    findings.inspect(null)
  }
})
watch(narrow, (value) => !value && drawer.close())

const onAgentPage = computed<boolean>(() => route.path === '/agent')
const routed = computed<boolean>(() => route.matched.length > 0)

useWorkspaceContextPublisher()
useNavChords()
useAgentUiActions()

useKeybinding(
  '.',
  (event) => {
    event.preventDefault()

    if (!onAgentPage.value) {
      agentPanel.toggle()
    }
  },
  { metaOrCtrl: true },
)

useKeybinding(
  'k',
  (event) => {
    event.preventDefault()
    ui.togglePalette()
  },
  { metaOrCtrl: true },
)

useKeybinding(
  'b',
  (event) => {
    event.preventDefault()

    if (narrow.value) {
      drawer.toggle()
    } else {
      sidebar.toggle()
    }
  },
  { metaOrCtrl: true },
)

useKeybinding('?', (event) => {
  const target = event.target as HTMLElement | null

  if (event.ctrlKey || event.metaKey || event.altKey || ui.dialog || target?.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target?.tagName ?? '')) {
    return
  }

  event.preventDefault()
  ui.open('shortcuts')
})

useKeybinding('Escape', (event) => {
  const target = event.target as HTMLElement | null

  if (ui.dialog || event.defaultPrevented || target?.closest?.('[role="dialog"], [role="menu"], [role="listbox"]')) {
    return
  }

  if (ui.paletteOpen) {
    ui.closePalette()

    return
  }

  if (listOpen.value) {
    listOpen.value = false

    return
  }

  if (drawer.open.value) {
    drawer.close()

    return
  }

  if (findings.inspectedId !== null) {
    findings.inspect(null)
  }
})

onMounted(async () => {
  realtime.connect()

  void safety.load()
  void bounty.loadAccounts().catch(() => undefined)
  await workspace.load()

  await proxy.loadStatus().catch(() => undefined)
})

onBeforeUnmount(() => realtime.disconnect())

function closeDialog(open: boolean): void {
  if (!open) {
    ui.close()
  }
}

/**
 * Picking a row of the page's list shows what was picked.
 */
function onPagePick(event: MouseEvent): void {
  if ((event.target as HTMLElement).closest('.p-nav-row, .p-proxy-nav__item')) {
    listOpen.value = false
  }
}

const exportReviews = useExportReviewStore()

/**
 * Move focus past the sidebar to the page, without
 * touching the URL.
 */
function skipToContent(): void {
  document.getElementById('main')?.focus()
}
</script>

<template>
  <MotionConfig reduced-motion="user">
    <TooltipProvider :delay-duration="350" :skip-delay-duration="250">
      <div class="p-app">
        <a class="p-app__skip" href="#main" @click.prevent="skipToContent">{{ t('shell.skip') }}</a>
        <PHaltBanner />
        <div class="p-app__body">
          <div v-if="workspace.error && !workspace.ready" class="p-app__offline">
            <PEmptyTorii
              :title="t('shell.offline.title')"
              :hint="t('shell.offline.hint', { error: workspace.error })"
            >
              <template #action>
                <PButton variant="primary" @click="workspace.load()">{{ t('common.actions.retry') }}</PButton>
              </template>
            </PEmptyTorii>
          </div>

          <template v-else>
            <div
              id="p-app-nav"
              class="p-app__nav"
              :class="{ 'is-drawer': narrow, 'is-open': narrow && drawer.open.value }"
              :inert="narrow && !drawer.open.value"
            >
              <PSidebar />
            </div>
            <Transition name="p-app-scrim">
              <div v-if="narrow && drawer.open.value" class="p-app__scrim" aria-hidden="true" @click="drawer.close()" />
            </Transition>
            <div v-if="!narrow" id="p-page-list" class="p-app__list" />
            <template v-else>
              <Transition name="p-app-scrim">
                <div v-if="listOpen" class="p-app__scrim is-below" aria-hidden="true" @click="listOpen = false" />
              </Transition>
              <div id="p-page-drop" class="p-app__drop" :class="{ 'is-open': listOpen }" :inert="!listOpen" @click="onPagePick" />
            </template>
            <RouterView v-slot="{ Component }">
              <component :is="Component" v-if="workspace.ready" />
              <PPageWait v-else />
            </RouterView>
            <PAgentPanel v-if="routed && !onAgentPage" />
          </template>
        </div>

        <PCommandPalette />

        <PNewTargetModal v-if="ui.dialog?.name === 'target'" :open="true" v-bind="ui.dialog.props" @update:open="closeDialog" />
        <PNewScanModal v-if="ui.dialog?.name === 'scan'" :open="true" v-bind="ui.dialog.props" @update:open="closeDialog" />
        <PRerunScanModal v-if="ui.dialog?.name === 'rerun'" :open="true" :scan="(ui.dialog.props.scan as ScanRecord)" @update:open="closeDialog" />
        <PNewFindingModal v-if="ui.dialog?.name === 'finding'" :open="true" v-bind="ui.dialog.props" @update:open="closeDialog" />
        <PLinkToFindingModal v-if="ui.dialog?.name === 'linkFinding'" :open="true" :flow-ids="(ui.dialog.props.flowIds as number[]) ?? []" :label="ui.dialog.props.label as string" @update:open="closeDialog" />
        <PNewSignatureModal v-if="ui.dialog?.name === 'signature'" :open="true" v-bind="ui.dialog.props" @update:open="closeDialog" />
        <PSourceCheckModal v-if="ui.dialog?.name === 'sourceCheck'" :open="true" :target-id="(ui.dialog.props.targetId as number)" @update:open="closeDialog" />
        <PTagManager v-if="ui.dialog?.name === 'tags'" :open="true" @update:open="closeDialog" />
        <PShortcutsSheet v-if="ui.dialog?.name === 'shortcuts'" :open="true" @update:open="closeDialog" />

        <PExportReview
          v-if="exportReviews.pending"
          :open="true"
          :description="exportReviews.pending.description"
          :reveal="exportReviews.pending.reveal"
          :noun="exportReviews.pending.noun"
          :load="exportReviews.pending.load"
          @confirm="exportReviews.pending.confirm()"
          @update:open="(value) => !value && exportReviews.close()"
        />

        <PToastStack />
      </div>
    </TooltipProvider>
  </MotionConfig>
</template>

<style scoped>
.p-app {
  width: 100%;
  height: 100%;
  display: flex;
  flex-direction: column;
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font-sans);
  font-size: var(--t-base);
  overflow: hidden;
}

.p-app__body {
  flex: 1;
  display: flex;
  min-height: 0;
  overflow: hidden;
}

.p-app__skip {
  position: fixed;
  top: 8px;
  left: 8px;
  z-index: 100;
  padding: 8px 14px;
  border-radius: var(--r-2);
  background: var(--bg-elev);
  box-shadow: 0 0 0 2px var(--focus), var(--shadow-2);
  color: var(--fg);
  font-size: var(--t-base);
  font-weight: 500;
  text-decoration: none;
  transform: translateY(-160%);
  transition: transform var(--dur-fast) var(--ease-out);
}

.p-app__skip:focus {
  transform: none;
  outline: none;
}

.p-app__nav {
  display: contents;
}

.p-app__nav.is-drawer {
  position: fixed;
  top: 0;
  bottom: 0;
  left: 0;
  z-index: 50;
  display: flex;
  max-width: calc(100vw - 48px);
  background: var(--bg);
  box-shadow: 24px 0 80px var(--shade-6);
  transform: translateX(calc(-100% - 24px));
  visibility: hidden;
  transition:
    transform 280ms var(--ease-out),
    visibility 0s linear 280ms;
}

.p-app__nav.is-drawer.is-open {
  transform: none;
  visibility: visible;
  transition: transform 280ms var(--ease-out);
}

.p-app__list {
  flex-shrink: 0;
  width: 240px;
  margin: 10px 0 10px 10px;
  padding: 0 10px 10px;
  overflow: hidden auto;
  border-radius: var(--r-4) 0 0 var(--r-4);
  background: var(--surface);
  box-shadow: 0 0 0 1px var(--edge);
}

.p-app__list:has(> .p-page-rail) {
  width: 48px !important;
  padding: 0;
}

.p-app__list:empty {
  display: none;
}

.p-app__list:not(:empty) + :deep(.p-sheet) {
  margin-left: 0;
  box-shadow: 0 0 0 1px var(--edge);
  animation: none;
  border-radius: 0 var(--r-4) var(--r-4) 0;
}

@media (max-width: 1366px) {
  .p-app__list {
    width: 220px;
    margin: 8px 0 8px 8px;
  }
}

.p-app__scrim {
  position: fixed;
  inset: 0;
  z-index: 49;
  background: var(--shade-5);
  backdrop-filter: blur(2px);
}

.p-app__scrim.is-below {
  top: 48px;
  z-index: 39;
}

.p-app__drop {
  position: fixed;
  top: 48px;
  left: 0;
  right: 0;
  z-index: 40;
  max-height: min(70dvh, 560px);
  overflow: hidden auto;
  padding: 0 10px 10px;
  border-radius: 0 0 var(--r-4) var(--r-4);
  background: var(--surface);
  box-shadow: 0 1px 0 var(--edge), 0 24px 48px var(--shade-5);
  visibility: hidden;
  opacity: 0;
  transform: translateY(-8px);
  transition: opacity 160ms var(--ease), transform 200ms var(--ease-out), visibility 0s linear 200ms;
}

.p-app__drop.is-open {
  visibility: visible;
  opacity: 1;
  transform: none;
  transition: opacity 160ms var(--ease), transform 200ms var(--ease-out);
}

@media (min-width: 640px) {
  .p-app__scrim.is-below,
  .p-app__drop {
    top: 56px;
  }

  .p-app__drop {
    left: 8px;
    right: 8px;
  }
}

.p-app-scrim-enter-active,
.p-app-scrim-leave-active {
  transition: opacity 240ms var(--ease-out);
}

.p-app-scrim-enter-from,
.p-app-scrim-leave-to {
  opacity: 0;
}

@media (prefers-reduced-motion: reduce) {
  .p-app__nav.is-drawer,
  .p-app__nav.is-drawer.is-open {
    transition: none;
  }
}

.p-app__offline {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
}
</style>
