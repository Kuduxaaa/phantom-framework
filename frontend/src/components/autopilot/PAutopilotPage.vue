<script setup lang="ts">
/**
 * One autopilot run: its goal, what it is doing now, and once it ends,
 * what it proved and the report it wrote from that. A running or
 * paused run's goal can be changed in place; the run tells its
 * research as soon as it is reachable, shown here while it waits.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import PAutopilotTimeline from './PAutopilotTimeline.vue'
import type { AutopilotRun } from '@/api/autopilotTypes'
import { useAutopilotStore } from '@/stores/autopilot'
import { useUiStore } from '@/stores/ui'
import { counted } from '@/utils/scanView'
import { fmtRel } from '@/utils/time'

interface Props {
  run: AutopilotRun
}

const props = defineProps<Props>()

const autopilot = useAutopilotStore()
const ui = useUiStore()
const router = useRouter()

const busy = ref<boolean>(false)
const editingGoal = ref<boolean>(false)
const goalDraft = ref<string>('')

const running = computed<boolean>(() => props.run.status === 'running')
const paused = computed<boolean>(() => props.run.status === 'paused')
const active = computed<boolean>(() => running.value || paused.value)

const STAGE_LABEL: Record<AutopilotRun['stage'], string> = { scan: 'Scanning', verify: 'Verifying what it found', report: 'Writing the report', done: 'Done' }

const line = computed<string>(() => [
  active.value ? (paused.value ? 'Paused' : STAGE_LABEL[props.run.stage]) : `${props.run.status.charAt(0).toUpperCase()}${props.run.status.slice(1)} ${fmtRel(new Date(props.run.finished_at ?? props.run.created_at))}`,
  props.run.actor === 'agent' ? 'Started by the agent' : '',
].filter(Boolean).join(' · '))

async function act(work: () => Promise<void>): Promise<void> {
  busy.value = true

  try {
    await work()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

const remove = (): Promise<void> => act(async () => {
  await autopilot.remove(props.run.id)
  await router.push('/autopilot')
})

function editGoal(): void {
  goalDraft.value = props.run.goal ?? ''
  editingGoal.value = true
}

const saveGoal = (): Promise<void> => act(async () => {
  await autopilot.redirect(props.run.id, goalDraft.value.trim() || null)
  editingGoal.value = false
})
</script>

<template>
  <div class="p-ap">
    <div class="p-ap__inner">
      <PBackLink to="/autopilot" label="Autopilot" />

      <header>
        <div>
          <h1>{{ run.target_identifier ?? `Target #${run.target_id}` }}</h1>
          <p>
            <PRunningPulse v-if="running" />
            {{ line }}
          </p>
        </div>
        <div class="p-ap__acts">
          <PButton v-if="paused" :disabled="busy" @click="act(() => autopilot.resume(run.id))">Resume</PButton>
          <PButton v-else-if="running" :disabled="busy" @click="act(() => autopilot.pause(run.id))">Pause</PButton>
          <PButton v-if="active" :disabled="busy" @click="act(() => autopilot.stop(run.id))">Stop</PButton>
          <PButton v-if="run.report_id" variant="primary" @click="router.push({ path: '/reports', query: { report: run.report_id } })">
            <template #icon><PIcon name="report" :size="12" /></template>
            Open the report
          </PButton>
          <PMoreMenu v-if="run.scan_id || !active" label="More">
            <DropdownMenuItem v-if="run.scan_id" @select="router.push(`/scans/${run.scan_id}`)"><PIcon name="scan" :size="13" /> Open the scan</DropdownMenuItem>
            <DropdownMenuItem v-if="!active" @select="remove"><PIcon name="trash" :size="13" /> Delete this run</DropdownMenuItem>
          </PMoreMenu>
        </div>
      </header>

      <div v-if="run.goal || active" class="p-ap__goal">
        <form v-if="editingGoal" class="p-ap__goalform" @submit.prevent="saveGoal">
          <PTextarea v-model="goalDraft" :rows="2" placeholder="What to focus on now, in your own words" aria-label="New goal" autofocus />
          <div class="p-ap__goalacts">
            <PButton type="submit" variant="primary" :disabled="busy">Save</PButton>
            <PButton type="button" :disabled="busy" @click="editingGoal = false">Cancel</PButton>
          </div>
        </form>
        <p v-else>
          <strong>Goal</strong> {{ run.goal || 'None yet' }}
          <span v-if="run.goal && active && !run.goal_applied" class="p-ap__goalwait">Telling the research&hellip;</span>
          <button v-if="active" type="button" class="p-ap__goaledit" @click="editGoal">{{ run.goal ? 'Change' : 'Set a goal' }}</button>
        </p>
      </div>
      <p v-if="run.error" class="p-ap__error" role="alert">{{ run.error }}</p>
      <p v-if="!run.unattended && active && run.stage === 'scan'" class="p-ap__attended">
        <PIcon name="clock" :size="14" />
        Waiting for your approval on data-changing test requests.
        <button v-if="run.scan_id" type="button" @click="router.push(`/scans/${run.scan_id}`)">Open the scan</button>
      </p>

      <section v-if="run.summary.findings_total || run.stage !== 'scan'" class="p-ap__summary">
        <div>
          <strong>{{ run.summary.findings_proven }}</strong>
          <span>proven</span>
        </div>
        <div v-if="run.summary.findings_tentative">
          <strong>{{ run.summary.findings_tentative }}</strong>
          <span>still need a look by hand</span>
        </div>
        <p v-if="!run.summary.findings_total && run.stage !== 'scan'">Nothing worth reporting was found.</p>
      </section>

      <section class="p-ap__timeline">
        <h2>What it did</h2>
        <PAutopilotTimeline :entries="[...run.timeline].reverse()" />
      </section>

      <p v-if="run.summary.checks_skipped.length" class="p-ap__skipped">
        <strong>{{ counted(run.summary.checks_skipped.length, 'lead') }} not independently confirmed:</strong>
        <span v-for="(skipped, index) in run.summary.checks_skipped" :key="index">{{ skipped }}</span>
      </p>
    </div>
  </div>
</template>

<style scoped>
.p-ap {
  flex: 1;
  min-height: 0;
  overflow: auto;
  container-type: inline-size;
}

.p-ap__inner {
  display: flex;
  flex-direction: column;
  gap: 24px;
  max-width: calc(var(--page-list) + 2 * var(--page-x));
  padding: var(--page-top) var(--page-x) 56px;
}

.p-ap header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
}

.p-ap h1 {
  margin: 0;
  overflow-wrap: anywhere;
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
}

.p-ap header p {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 6px 0 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-ap__acts {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 8px;
}

.p-ap__goal {
  margin: 0;
  padding: 14px 16px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-ap__goal strong {
  margin-right: 8px;
  color: var(--fg);
}

.p-ap__goal p {
  margin: 0;
}

.p-ap__goalwait {
  margin-left: 8px;
  color: var(--fg-faint);
  font-style: italic;
}

.p-ap__goaledit {
  margin-left: 10px;
  padding: 0;
  border: none;
  background: none;
  color: var(--accent);
  font-size: inherit;
  cursor: pointer;
}

.p-ap__goaledit:hover {
  text-decoration: underline;
}

.p-ap__goalform {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-ap__goalacts {
  display: flex;
  gap: 8px;
}

.p-ap__error {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}

.p-ap__attended {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  padding: 10px 16px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-ap__attended > svg {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-ap__attended button {
  margin-left: auto;
  flex-shrink: 0;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--accent);
}

.p-ap__summary {
  display: flex;
  gap: 32px;
  padding: 20px 24px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-ap__summary div {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-ap__summary strong {
  font-size: var(--t-2xl);
  font-weight: 500;
  letter-spacing: -0.01em;
}

.p-ap__summary span {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-ap__summary p {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-ap__timeline h2 {
  margin: 0 0 16px;
  font-size: var(--t-base);
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-ap__skipped {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 14px 16px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-ap__skipped strong {
  color: var(--fg-subtle);
  font-weight: 500;
}

.p-ap__skipped span {
  overflow-wrap: anywhere;
}

@container (max-width: 820px) {
  .p-ap__inner {
    padding: 28px 24px 40px;
  }
}

@container (max-width: 560px) {
  .p-ap__inner {
    padding: 20px 16px 32px;
  }

  .p-ap header {
    flex-direction: column;
    gap: 16px;
  }
}
</style>
