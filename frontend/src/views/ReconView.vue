<script setup lang="ts">
/**
 * Recon: a field for one host with the hosts looked at before, and at
 * `/recon/:id` one run (`PReconPage`).
 */

import { computed, watch } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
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

const LEARNS: { title: string; text: string }[] = [
  { title: 'Names', text: 'Its subdomains, and the ones anyone could claim.' },
  { title: 'Software', text: 'What the site runs on, and which ports are open.' },
  { title: 'Protection', text: 'TLS, mail and header settings, with a fix for each weak one.' },
  { title: 'History', text: 'Who registered it, and addresses kept by public archives.' },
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
        <PPageHead title="Recon" hint="What a host shows before you test it.">
          <template #tabs><PGroupTabs v-if="group" class="p-recon-tabs" :group="group" :view="view" /></template>
        </PPageHead>

        <PReconForm @started="open" />
        <section v-if="recon.items.length" class="p-recon-hosts">
          <h2>Earlier lookups</h2>
          <PReconCards :runs="recon.items" @open="open" />
        </section>
        <dl v-else class="p-learn">
          <div v-for="item in LEARNS" :key="item.title"><dt>{{ item.title }}</dt><dd>{{ item.text }}</dd></div>
        </dl>
      </div>
    </div>

    <PEmptyTorii v-else-if="!workspace.current" as="h1" title="Nothing here yet" hint="Add a target in Overview first." />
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
  margin-top: 16px;
}

.p-recon-hosts h2 {
  margin: 0 0 6px;
  font-size: var(--t-md);
  font-weight: 500;
}
</style>
