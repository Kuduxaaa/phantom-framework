<script setup lang="ts">
/**
 * Runs, newest first, one line each with their stage and what they
 * proved.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import type { AutopilotRun } from '@/api/autopilotTypes'
import { counted } from '@/utils/scanView'
import { fmtRel } from '@/utils/time'

interface Props {
  runs: AutopilotRun[]
}

defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const STAGE_LABEL: Record<AutopilotRun['stage'], string> = { scan: 'Scanning', verify: 'Verifying', report: 'Writing the report', done: 'Done' }

function said(run: AutopilotRun): string {
  if (run.status === 'running' || run.status === 'paused') {
    return `${run.status === 'paused' ? 'Paused · ' : ''}${STAGE_LABEL[run.stage]}`
  }

  if (run.status === 'completed') {
    return run.summary.findings_proven ? counted(run.summary.findings_proven, 'finding') : 'Nothing proven'
  }

  return run.status.charAt(0).toUpperCase() + run.status.slice(1)
}
</script>

<template>
  <ul class="p-apcards">
    <li v-for="run in runs" :key="run.id">
      <button type="button" @click="emit('open', run.id)">
        <span class="p-apcards__mark" :class="{ 'is-bad': run.status === 'failed' }">
          <PRunningPulse v-if="run.status === 'running'" />
          <i v-else aria-hidden="true" />
        </span>
        <strong>{{ run.target_identifier ?? `Target #${run.target_id}` }}</strong>
        <small>{{ said(run) }}</small>
        <span class="p-apcards__facts">
          <span v-if="run.goal" class="p-apcards__goal">{{ run.goal }}</span>
          <time>{{ fmtRel(new Date(run.finished_at ?? run.started_at ?? run.created_at)) }}</time>
        </span>
        <PIcon class="p-apcards__go" name="chevron-right" :size="13" />
      </button>
    </li>
  </ul>
</template>

<style scoped>
.p-apcards {
  container-type: inline-size;
  margin: 0;
  padding: 6px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
  list-style: none;
}

.p-apcards button {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  height: 44px;
  padding: 0 12px;
  border-radius: calc(var(--r-4) - 6px);
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-apcards button:hover {
  background: var(--hover);
}

.p-apcards button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-apcards__mark {
  display: grid;
  flex-shrink: 0;
  place-items: center;
  width: 12px;
}

.p-apcards__mark i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
}

.p-apcards__mark.is-bad i {
  background: var(--err);
}

.p-apcards :is(strong, small) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-apcards strong {
  flex-shrink: 0;
  max-width: 35%;
  font-weight: 500;
  color: var(--fg);
}

.p-apcards small {
  flex-shrink: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-apcards__facts {
  display: flex;
  flex: 1;
  min-width: 0;
  align-items: center;
  justify-content: flex-end;
  gap: 18px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-apcards__goal {
  overflow: hidden;
  flex: 1;
  min-width: 0;
  text-overflow: ellipsis;
  white-space: nowrap;
  text-align: right;
}

.p-apcards time {
  flex-shrink: 0;
  min-width: 62px;
  text-align: right;
}

.p-apcards__go {
  flex-shrink: 0;
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease);
}

.p-apcards button:is(:hover, :focus-visible) .p-apcards__go {
  opacity: 1;
}

@container (max-width: 640px) {
  .p-apcards :is(small, .p-apcards__goal, .p-apcards__go) {
    display: none;
  }

  .p-apcards strong {
    flex: 1;
    max-width: none;
  }
}
</style>
