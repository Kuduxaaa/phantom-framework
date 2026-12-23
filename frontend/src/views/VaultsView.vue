<script setup lang="ts">
/**
 * The overview of the research. Overview says where it stands and what
 * to look at first; Scope holds what may be tested; Rules the limits,
 * sessions and data policy; Summary the risk figures for a status
 * update. Every figure comes from the backend.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PTargetTabs, { type TargetTab } from '@/components/targets/PTargetTabs.vue'
import PVaultFigures from '@/components/vaults/PVaultFigures.vue'
import PVaultFirst from '@/components/vaults/PVaultFirst.vue'
import PVaultHero from '@/components/vaults/PVaultHero.vue'
import PVaultScope from '@/components/vaults/PVaultScope.vue'
import PVaultEngagement from '@/components/vaults/PVaultEngagement.vue'
import PVaultExecutive from '@/components/vaults/PVaultExecutive.vue'
import PVaultDataPolicy from '@/components/vaults/PVaultDataPolicy.vue'
import PVaultSessions from '@/components/vaults/PVaultSessions.vue'
import PVaultTraffic from '@/components/vaults/PVaultTraffic.vue'
import { useVaultPulse } from '@/composables/useVaultPulse'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

const vaults = useVaultsStore()
const ui = useUiStore()

type VaultTab = 'overview' | 'scope' | 'rules' | 'summary'

const TABS: TargetTab<VaultTab>[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'scope',    label: 'Scope' },
  { id: 'rules',    label: 'Rules' },
  { id: 'summary',  label: 'Summary' },
]

const tab = ref<VaultTab>('overview')

const activeId = computed<number | null>(() => vaults.activeId)

const pulse = useVaultPulse(activeId)
</script>

<template>
  <PMainPanel>
    <Transition name="p-vault-swap" mode="out-in">
      <div v-if="vaults.active" :key="vaults.active.id" class="p-vault">
        <PVaultHero :vault="vaults.active" />

        <PTargetTabs v-model="tab" :tabs="TABS" />

        <div v-if="tab === 'overview'" class="p-vault__body">
          <PVaultFigures :vault="vaults.active" :requests="pulse.requests.value" :hosts="pulse.hosts.value.length" />
          <PVaultFirst />
          <PVaultTraffic v-if="pulse.topHosts.value.length > 1" :hosts="pulse.topHosts.value" :loading="pulse.loading.value" />
        </div>

        <PVaultScope v-else-if="tab === 'scope'" :vault="vaults.active" />

        <div v-else-if="tab === 'rules'" class="p-vault__body">
          <PVaultEngagement :vault-id="vaults.active.id" />
          <PVaultSessions :vault-id="vaults.active.id" />
          <PVaultDataPolicy :vault-id="vaults.active.id" />
        </div>

        <PVaultExecutive v-else :vault-id="vaults.active.id" />
      </div>

      <PEmptyTorii v-else-if="vaults.error" title="Cannot load your research" :hint="vaults.error">
        <template #action>
          <PButton variant="secondary" @click="vaults.load()">
            <template #icon><PIcon name="refresh" :size="12" /></template>
            Retry
          </PButton>
        </template>
      </PEmptyTorii>

      <PEmptyTorii
        v-else-if="vaults.loaded && !vaults.items.length"
        title="Nothing here yet"
        hint="Set up the place your targets, traffic and findings go."
      >
        <template #action>
          <PButton variant="primary" @click="vaults.createEmpty().catch(ui.fail)">Start</PButton>
        </template>
      </PEmptyTorii>
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-vault {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 24px;
  padding: 40px 48px 64px;
}

.p-vault > * {
  width: 100%;
  max-width: 860px;
  margin-inline: auto;
}

.p-vault__body {
  display: flex;
  flex-direction: column;
  gap: 36px;
  min-width: 0;
}

.p-vault-swap-enter-active,
.p-vault-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur-slow) var(--ease-out);
}

.p-vault-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-vault-swap-leave-to {
  opacity: 0;
}

@media (max-width: 639.98px) {
  .p-vault {
    gap: 16px;
    padding: 16px 12px 40px;
  }
}
</style>
