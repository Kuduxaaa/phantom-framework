<script setup lang="ts">
/**
 * The hosts looked at, newest first, one line each with what stood out.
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
  <ul class="p-runs p-rhosts">
    <li v-for="run in runs" :key="run.id">
      <button type="button" @click="emit('open', run.id)">
        <span class="p-rhosts__mark" :class="{ 'is-some': run.issues }">
          <PRunningPulse v-if="run.status === 'running'" />
          <i v-else aria-hidden="true" />
        </span>
        <strong class="p-wire">{{ reconHost(run) }}</strong>
        <small>{{ said(run) }}</small>
        <span class="p-rhosts__facts">
          <span v-if="run.subdomains">{{ counted(run.subdomains, 'subdomain') }}</span>
          <span v-if="run.status !== 'running'" :class="{ 'is-some': run.issues }">{{ run.issues ? counted(run.issues, 'issue') : 'No issues' }}</span>
          <time>{{ fmtRel(new Date(run.finished_at ?? run.created_at)) }}</time>
        </span>
        <PIcon class="p-rhosts__go" name="chevron-right" :size="13" />
      </button>
    </li>
  </ul>
</template>

<style scoped>
.p-rhosts__mark {
  display: grid;
  flex-shrink: 0;
  place-items: center;
  width: 12px;
}

.p-rhosts__mark i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
}

.p-rhosts__mark.is-some i {
  background: var(--warn);
}

.p-rhosts :is(strong, small) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-rhosts strong {
  flex-shrink: 0;
  max-width: 45%;
  font-weight: 500;
  color: var(--fg);
}

.p-rhosts small {
  flex: 1;
  min-width: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rhosts__facts {
  display: flex;
  flex-shrink: 0;
  gap: 18px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rhosts__facts .is-some {
  color: var(--warn);
}

.p-rhosts time {
  min-width: 62px;
  text-align: right;
}

.p-rhosts__go {
  flex-shrink: 0;
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease);
}

.p-rhosts button:is(:hover, :focus-visible) .p-rhosts__go {
  opacity: 1;
}

@container (max-width: 560px) {
  .p-rhosts :is(small, .p-rhosts__go),
  .p-rhosts__facts > :first-child:not(:last-child):not(.is-some) {
    display: none;
  }

  .p-rhosts strong {
    flex: 1;
    max-width: none;
  }
}
</style>
