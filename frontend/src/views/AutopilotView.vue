<script setup lang="ts">
/**
 * Autopilot: a field for a goal and the runs met before, and at
 * `/autopilot/:id` one run (`PAutopilotPage`).
 */

import { computed, watch } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'
import PAutopilotCards from '@/components/autopilot/PAutopilotCards.vue'
import PAutopilotForm from '@/components/autopilot/PAutopilotForm.vue'
import PAutopilotPage from '@/components/autopilot/PAutopilotPage.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { useAutopilotStore } from '@/stores/autopilot'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const LEARNS: { icon: IconName; title: string; text: string }[] = [
  { icon: 'globe', title: 'One address', text: 'Give it a start address and, if you like, a goal.' },
  { icon: 'cpu', title: 'Unattended', text: 'It maps the site, tests it, and asks nobody for every step.' },
  { icon: 'check', title: 'Verified', text: 'Nothing is reported on the model\u2019s say-so alone; it checks itself.' },
  { icon: 'report', title: 'One report', text: 'What it proved, with the proof; what it could not, left for you.' },
]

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
        <PPageHead title="Autopilot" hint="Give it a goal and a target; it does the rest." />

        <PAutopilotForm @started="open" />
        <section v-if="autopilot.items.length" class="p-autopilot-runs">
          <h2>Earlier runs</h2>
          <PAutopilotCards :runs="autopilot.items" @open="open" />
        </section>
        <ul v-else class="p-autopilot-learn">
          <li v-for="item in LEARNS" :key="item.title"><PIcon :name="item.icon" :size="16" /><strong>{{ item.title }}</strong><p>{{ item.text }}</p></li>
        </ul>
      </div>
    </div>

    <PEmptyTorii v-else-if="!workspace.current" as="h1" title="Nothing here yet" hint="Add a target in Overview, then point autopilot at it." />
    <div v-else class="p-page" role="status" aria-busy="true" aria-label="Loading" />
  </PMainPanel>
</template>

<style scoped>
.p-autopilot-runs {
  margin-top: 20px;
}

.p-autopilot-runs h2 {
  margin: 0 0 10px;
  font-size: var(--t-base);
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-autopilot-learn {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 28px;
  margin-top: 24px;
  padding: 0;
  list-style: none;
}

.p-autopilot-learn svg {
  color: var(--fg-faint);
}

.p-autopilot-learn strong {
  display: block;
  margin-top: 12px;
  font-size: var(--t-md);
  font-weight: 500;
}

.p-autopilot-learn p {
  margin: 4px 0 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}
</style>
