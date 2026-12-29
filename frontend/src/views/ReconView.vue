<script setup lang="ts">
/**
 * Recon: a field for one host with the hosts looked at before, and at
 * `/recon/:id` one run (`PReconPage`).
 */

import { computed, watch } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PReconCards from '@/components/recon/PReconCards.vue'
import PReconForm from '@/components/recon/PReconForm.vue'
import PReconPage from '@/components/recon/PReconPage.vue'
import PGroupTabs from '@/components/shell/PGroupTabs.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { useShellPlace } from '@/composables/useShellPlace'
import { useReconStore } from '@/stores/recon'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const LEARNS: { icon: IconName; title: string; text: string }[] = [
  { icon: 'globe', title: 'Names', text: 'The subdomains they forgot about, and the ones anyone could claim.' },
  { icon: 'cpu', title: 'Software', text: 'What runs behind the front page, and which doors are open.' },
  { icon: 'lock', title: 'Protection', text: 'How well it is locked, and what to fix where it is not.' },
  { icon: 'clock', title: 'History', text: 'Who owns it, and the pages it hoped the internet forgot.' },
]

const recon = useReconStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const { view, group } = useShellPlace()

const { id, open } = useRouteObject('/recon', {
  exists: (runId) => recon.items.some((item) => item.id === runId),
  ready:  () => recon.ready,
})

const run = computed(() => (id.value !== null && recon.current?.id === id.value ? recon.current : null))

watch([id, () => recon.ready], ([next, ready]) => {
  if (ready) {
    recon.open(next).catch(ui.fail)
  }
}, { immediate: true })
</script>

<template>
  <PMainPanel>
    <PReconPage v-if="run" :key="run.id" :run="run" />

    <div v-else-if="workspace.current && recon.ready && id === null" class="p-page">
      <div class="p-page__body">
        <PPageHead title="Recon" hint="Snoop first, test later.">
          <template #tabs><PGroupTabs v-if="group" class="p-recon-tabs" :group="group" :view="view" /></template>
        </PPageHead>

        <PReconForm @started="open" />
        <section v-if="recon.items.length" class="p-recon-hosts">
          <h2>Already met</h2>
          <PReconCards :runs="recon.items" @open="open" />
        </section>
        <ul v-else class="p-recon-learn">
          <li v-for="item in LEARNS" :key="item.title"><PIcon :name="item.icon" :size="16" /><strong>{{ item.title }}</strong><p>{{ item.text }}</p></li>
        </ul>
      </div>
    </div>

    <PEmptyTorii v-else-if="!workspace.current" as="h1" title="Nothing here yet" hint="Add a target in Overview and we can get nosy." />
    <div v-else class="p-page" role="status" aria-busy="true" aria-label="Loading" />
  </PMainPanel>
</template>

<style scoped>
.p-recon-tabs {
  width: 300px;
  max-width: 100%;
  margin: 0;
}

.p-recon-hosts {
  margin-top: 20px;
}

.p-recon-hosts h2 {
  margin: 0 0 10px;
  font-size: var(--t-base);
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-recon-learn {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 28px;
  margin-top: 24px;
  padding: 0;
  list-style: none;
}

.p-recon-learn svg {
  color: var(--fg-faint);
}

.p-recon-learn strong {
  display: block;
  margin-top: 12px;
  font-size: var(--t-md);
  font-weight: 500;
}

.p-recon-learn p {
  margin: 4px 0 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}
</style>
