<script setup lang="ts">
/**
 * The overview of the research. Overview says where it stands and what
 * to look at first; Scope holds what may be tested; Rules the limits,
 * sessions and data policy; Summary the risk figures for a status
 * update. The open tab is in the address (`?tab=scope`), so other pages
 * link to it. Every figure comes from the backend.
 */

import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { t } from '@/i18n'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PTargetTabs, { type TargetTab } from '@/components/targets/PTargetTabs.vue'
import PWorkspaceFigures from '@/components/workspace/PWorkspaceFigures.vue'
import PWorkspaceFirst from '@/components/workspace/PWorkspaceFirst.vue'
import PWorkspaceHero from '@/components/workspace/PWorkspaceHero.vue'
import PWorkspaceScope from '@/components/workspace/PWorkspaceScope.vue'
import PWorkspaceEngagement from '@/components/workspace/PWorkspaceEngagement.vue'
import PWorkspaceExecutive from '@/components/workspace/PWorkspaceExecutive.vue'
import PWorkspaceDataPolicy from '@/components/workspace/PWorkspaceDataPolicy.vue'
import PWorkspaceSessions from '@/components/workspace/PWorkspaceSessions.vue'
import PWorkspaceTraffic from '@/components/workspace/PWorkspaceTraffic.vue'
import { useWorkspacePulse } from '@/composables/useWorkspacePulse'
import { useWorkspaceStore } from '@/stores/workspace'

const workspace = useWorkspaceStore()
const route = useRoute()
const router = useRouter()

type WorkspaceTab = 'overview' | 'scope' | 'rules' | 'summary'

const tabs = computed<TargetTab<WorkspaceTab>[]>(() => [
  { id: 'overview', label: t('workspace.tabs.overview') },
  { id: 'scope',    label: t('workspace.tabs.scope') },
  { id: 'rules',    label: t('workspace.tabs.rules') },
  { id: 'summary',  label: t('workspace.tabs.summary') },
])

const tab = computed<WorkspaceTab>({
  get: () => tabs.value.find((item) => item.id === route.query.tab)?.id ?? 'overview',
  set: (next) => void router.replace({ query: next === 'overview' ? {} : { tab: next } }),
})

const pulse = useWorkspacePulse()
</script>

<template>
  <PMainPanel>
    <Transition name="p-workspace-swap" mode="out-in">
      <div v-if="workspace.current" class="p-workspace">
        <PWorkspaceHero />

        <PTargetTabs v-model="tab" :tabs="tabs" />

        <div v-if="tab === 'overview'" class="p-workspace__body">
          <PWorkspaceFigures :workspace="workspace.current" :requests="pulse.requests.value" :hosts="pulse.hosts.value.length" />
          <PWorkspaceFirst>
            <template #aside>
              <PWorkspaceTraffic v-if="pulse.topHosts.value.length > 1" :hosts="pulse.topHosts.value" :loading="pulse.loading.value" />
            </template>
          </PWorkspaceFirst>
        </div>

        <PWorkspaceScope v-else-if="tab === 'scope'" :workspace="workspace.current" />

        <div v-else-if="tab === 'rules'" class="p-workspace__body">
          <PWorkspaceEngagement />
          <PWorkspaceSessions />
          <PWorkspaceDataPolicy />
        </div>

        <PWorkspaceExecutive v-else />
      </div>

      <PEmptyTorii v-else-if="workspace.error" :title="t('workspace.loadError')" :hint="workspace.error">
        <template #action>
          <PButton variant="secondary" @click="workspace.load()">
            <template #icon><PIcon name="refresh" :size="12" /></template>
            {{ t('common.actions.retry') }}
          </PButton>
        </template>
      </PEmptyTorii>
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-workspace {
  flex: 1;
  min-height: 0;
  overflow: auto;
  scrollbar-gutter: stable;
  display: flex;
  flex-direction: column;
  gap: 28px;
  padding: var(--page-top) var(--page-x) 64px;
}

.p-workspace > * {
  width: 100%;
  max-width: var(--page-list);
}

.p-workspace__body {
  display: flex;
  flex-direction: column;
  gap: 32px;
  min-width: 0;
  container-type: inline-size;
}

.p-workspace-swap-enter-active,
.p-workspace-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur-slow) var(--ease-out);
}

.p-workspace-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-workspace-swap-leave-to {
  opacity: 0;
}

@media (max-width: 639.98px) {
  .p-workspace {
    gap: 16px;
    padding: 16px 12px 40px;
  }
}
</style>
