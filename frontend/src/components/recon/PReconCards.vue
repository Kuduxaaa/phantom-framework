<script setup lang="ts">
/**
 * The hosts looked at, newest first, each as a card with what stood out.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import type { ReconSummary } from '@/api/reconTypes'
import { reconHost } from '@/utils/recon'
import { counted } from '@/utils/scanView'
import { fmtRel } from '@/utils/time'

interface Props {
  runs: ReconSummary[]
}

defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

function ended(run: ReconSummary): number {
  return run.steps.filter((step) => step.state !== 'waiting' && step.state !== 'running').length
}

function said(run: ReconSummary): string {
  if (run.status === 'running') {
    return `${ended(run)} of ${run.steps.length} steps`
  }

  return run.status === 'completed' ? run.title ?? (run.active ? 'No page title' : 'Public records only') : run.status.charAt(0).toUpperCase() + run.status.slice(1)
}
</script>

<template>
  <div class="p-rcards">
    <button v-for="run in runs" :key="run.id" type="button" @click="emit('open', run.id)">
      <span class="p-rcards__top">
        <span class="p-rcards__mark">
          <PRunningPulse v-if="run.status === 'running'" />
          <PIcon v-else name="globe" :size="16" />
        </span>
        <time>{{ fmtRel(new Date(run.finished_at ?? run.created_at)) }}</time>
      </span>
      <strong>{{ reconHost(run) }}</strong>
      <small>{{ said(run) }}</small>
      <span class="p-rcards__foot">
        <template v-if="run.status === 'running'">
          <i class="p-rcards__track" aria-hidden="true"><b :style="{ transform: `scaleX(${ended(run) / run.steps.length})` }" /></i>
        </template>
        <template v-else>
          <span :class="{ 'is-some': run.issues }">{{ run.issues ? counted(run.issues, 'issue') : 'No issues' }}</span>
          <span v-if="run.subdomains">{{ counted(run.subdomains, 'subdomain') }}</span>
        </template>
      </span>
    </button>
  </div>
</template>

<style scoped>
.p-rcards {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(270px, 1fr));
  gap: 14px;
}

.p-rcards button {
  display: flex;
  flex-direction: column;
  min-width: 0;
  padding: 20px;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
  font-variant-numeric: tabular-nums;
  text-align: left;
  transition: background-color var(--dur) var(--ease), box-shadow var(--dur) var(--ease);
}

.p-rcards button:hover {
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-rcards button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}

.p-rcards__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 18px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-rcards__mark {
  display: grid;
  place-items: center;
  width: 36px;
  height: 36px;
  border-radius: var(--r-3);
  background: var(--hover);
  color: var(--fg-subtle);
}

.p-rcards :is(strong, small) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-rcards strong {
  font-size: 15px;
  font-weight: 500;
  color: var(--fg);
}

.p-rcards small {
  margin-top: 3px;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-rcards__foot {
  display: flex;
  align-items: center;
  gap: 16px;
  min-height: 18px;
  margin-top: 18px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.is-some {
  color: var(--warn);
}

.p-rcards__track {
  flex: 1;
  height: 2px;
  overflow: hidden;
  border-radius: 1px;
  background: var(--line-strong);
}

.p-rcards__track b {
  display: block;
  height: 100%;
  background: var(--fg);
  transform-origin: left;
  transition: transform var(--dur-slow) var(--ease-out);
}
</style>
