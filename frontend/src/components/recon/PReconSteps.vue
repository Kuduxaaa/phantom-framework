<script setup lang="ts">
/**
 * The steps of a recon run in their order, each with how it went. A step
 * that was skipped or failed says why under its name.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import type { ReconStep } from '@/api/reconTypes'
import { STEP_TITLES } from '@/utils/recon'

interface Props {
  steps: ReconStep[]
}

defineProps<Props>()

const SAID: Record<ReconStep['state'], string> = { done: 'Done', running: 'Running', waiting: 'Waiting', stopped: 'Stopped', skipped: 'Skipped', failed: 'Failed' }
</script>

<template>
  <ol class="p-rsteps">
    <li v-for="step in steps" :key="step.name" :class="`is-${step.state}`">
      <span class="p-rsteps__mark">
        <PIcon v-if="step.state === 'done'" name="check" :size="11" />
        <PIcon v-else-if="step.state === 'failed' || step.state === 'stopped'" name="close" :size="10" />
        <PRunningPulse v-else-if="step.state === 'running'" />
      </span>
      <span>
        <strong>{{ STEP_TITLES[step.name] }}</strong>
        <small>{{ step.note ?? SAID[step.state] }}</small>
      </span>
    </li>
  </ol>
</template>

<style scoped>
.p-rsteps {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 20px 24px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-rsteps li {
  display: grid;
  grid-template-columns: 20px minmax(0, 1fr);
  gap: 10px;
}

.p-rsteps__mark {
  display: grid;
  place-items: center;
  width: 20px;
  height: 20px;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--fg-faint);
}

.is-done .p-rsteps__mark {
  background: var(--fg);
  box-shadow: none;
  color: var(--surface);
}

.is-failed .p-rsteps__mark,
.is-stopped .p-rsteps__mark {
  color: var(--err);
}

.p-rsteps strong {
  display: block;
  font-size: var(--t-base);
  font-weight: 500;
  line-height: 20px;
}

.p-rsteps small {
  display: block;
  overflow-wrap: anywhere;
  font-size: var(--t-base);
  line-height: 1.45;
  color: var(--fg-faint);
}

.is-waiting strong,
.is-skipped strong {
  color: var(--fg-subtle);
}

@container (max-width: 820px) {
  .p-rsteps {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@container (max-width: 480px) {
  .p-rsteps {
    grid-template-columns: minmax(0, 1fr);
    gap: 14px;
  }
}
</style>
