<script setup lang="ts">
/**
 * Autopilot: a field for a goal and the runs met before, and at
 * `/autopilot/:id` one run (`PAutopilotPage`).
 */

import { computed, watch } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PAutopilotCards from '@/components/autopilot/PAutopilotCards.vue'
import PAutopilotForm from '@/components/autopilot/PAutopilotForm.vue'
import PAutopilotPage from '@/components/autopilot/PAutopilotPage.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { useAutopilotStore } from '@/stores/autopilot'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const autopilot = useAutopilotStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const { id, open } = useRouteObject('/autopilot', {
  exists: (runId) => autopilot.items.some((item) => item.id === runId),
  ready:  () => autopilot.ready,
})

const run = computed(() => (id.value !== null && autopilot.current?.id === id.value ? autopilot.current : null))

watch([id, () => autopilot.ready], ([next, ready]) => {
  if (ready) {
    autopilot.open(next).catch(ui.fail)
  }
}, { immediate: true })
</script>

<template>
  <PMainPanel>
    <PAutopilotPage v-if="run" :key="run.id" :run="run" />

    <div v-else-if="workspace.current && autopilot.ready && id === null" class="p-page">
      <div class="p-page__body">
        <PPageHead title="Autopilot" hint="Maps an address, tests it, checks what it finds and writes a report. It stays in scope." />

        <PAutopilotForm @started="open" />
        <section v-if="autopilot.items.length" class="p-autopilot-runs">
          <h2>Earlier runs</h2>
          <PAutopilotCards :runs="autopilot.items" @open="open" />
        </section>
      </div>
    </div>

    <PEmptyTorii v-else-if="!workspace.current" as="h1" title="Nothing here yet" hint="Add a target in Overview first." />
    <div v-else class="p-page" role="status" aria-busy="true" aria-label="Loading" />
  </PMainPanel>
</template>

<style scoped>
.p-autopilot-runs {
  margin-top: 16px;
}

.p-autopilot-runs h2 {
  margin: 0 0 6px;
  font-size: var(--t-md);
  font-weight: 500;
}
</style>
