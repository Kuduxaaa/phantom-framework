<script setup lang="ts">
/**
 * Team: a goal for several agents and the goals they worked on before; at
 * `/team/:id` one of them (`PTeamRun`).
 */

import { computed, watch } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PTeamRun from '@/components/team/PTeamRun.vue'
import PTeamStart from '@/components/team/PTeamStart.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { useTeamStore } from '@/stores/team'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { DUTIES, runLine } from '@/utils/team'
import { fmtRel } from '@/utils/time'

const team = useTeamStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const { id, open } = useRouteObject('/team', {
  exists: (runId) => team.runs.some((item) => item.id === runId),
  ready:  () => team.ready,
})

const run = computed(() => (id.value !== null && team.current?.id === id.value ? team.current : null))

watch([id, () => team.ready], ([next, ready]) => {
  if (ready) {
    team.open(next).catch(ui.fail)
  }
}, { immediate: true })
</script>

<template>
  <PMainPanel>
    <PTeamRun v-if="run" :key="run.id" :run="run" />

    <div v-else-if="workspace.current && team.ready && id === null" class="p-page">
      <div class="p-page__body p-teamview">
        <PPageHead title="Team" hint="Several heads on one goal. One of them is there to disagree." />

        <PTeamStart @started="open" />

        <section v-if="team.runs.length">
          <h2>Earlier</h2>
          <ul>
            <li v-for="item in team.runs" :key="item.id">
              <button type="button" @click="open(item.id)">
                <span>{{ item.goal }}</span>
                <small :class="{ 'is-on': item.status === 'running' }">{{ runLine(item) }}</small>
                <time :datetime="item.created_at">{{ fmtRel(new Date(item.created_at)) }}</time>
              </button>
            </li>
          </ul>
        </section>

        <ol v-else class="p-teamview__how">
          <li v-for="(duty, place) in DUTIES" :key="duty.value"><i>{{ place + 1 }}</i><strong>{{ duty.label }}</strong><p>{{ duty.text }}</p></li>
        </ol>
      </div>
    </div>

    <PEmptyTorii v-else-if="!workspace.current" as="h1" title="Nothing here yet" hint="Add a target in Overview, then the team has something to chew on." />
    <div v-else class="p-page" role="status" aria-busy="true" aria-label="Loading" />
  </PMainPanel>
</template>

<style scoped>
.p-teamview {
  --page-width: 860px;
}

.p-teamview section {
  margin-top: 28px;
}

.p-teamview h2 {
  margin: 0 0 6px;
  font-size: 13px;
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-teamview ul,
.p-teamview__how {
  margin-block: 0;
  padding: 0;
  list-style: none;
}

.p-teamview ul button {
  display: flex;
  align-items: center;
  gap: 16px;
  width: calc(100% + 24px);
  min-height: 48px;
  margin-inline: -12px;
  padding: 0 12px;
  border-radius: var(--r-3);
  text-align: left;
}

.p-teamview ul button:hover {
  background: var(--hover);
}

.p-teamview ul span {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 14px;
}

.p-teamview small,
.p-teamview time {
  flex-shrink: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-teamview small.is-on {
  color: var(--fg);
}

.p-teamview__how {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 24px;
  margin-top: 32px;
}

.p-teamview__how i {
  font-size: 12.5px;
  font-style: normal;
  color: var(--fg-faint);
}

.p-teamview__how strong {
  display: block;
  margin-top: 8px;
  font-size: 14px;
  font-weight: 500;
}

.p-teamview__how p {
  margin: 4px 0 0;
  font-size: 13px;
  line-height: 1.55;
  color: var(--fg-subtle);
}
</style>
