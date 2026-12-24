<script setup lang="ts">
/**
 * The stages of a scan from left to right, each with what it does and,
 * while it runs, how far it is. A finished scan keeps them, so it shows
 * what was done and what was left out.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import type { ScanStage } from '@/utils/scanStages'

interface Props {
  stages: ScanStage[]
}

defineProps<Props>()

const SAID: Record<ScanStage['state'], string> = { done: 'Done', running: 'Running', waiting: 'Waiting', stopped: 'Stopped', skipped: 'Not run' }
</script>

<template>
  <ol class="p-stages">
    <li v-for="stage in stages" :key="stage.name" :class="`is-${stage.state}`">
      <span class="p-stages__rail">
        <span class="p-stages__mark" :title="SAID[stage.state]">
          <PIcon v-if="stage.state === 'done'" name="check" :size="12" />
          <PIcon v-else-if="stage.state === 'stopped'" name="close" :size="11" />
          <PRunningPulse v-else-if="stage.state === 'running'" />
          <span class="sr-only">{{ SAID[stage.state] }}</span>
        </span>
        <i aria-hidden="true"><b :style="{ transform: `scaleX(${stage.state === 'done' ? 1 : stage.share})` }" /></i>
      </span>
      <strong>{{ stage.title }}</strong>
      <small>{{ stage.text }}</small>
    </li>
  </ol>
</template>

<style scoped>
.p-stages {
  display: grid;
  grid-auto-flow: column;
  grid-auto-columns: minmax(0, 1fr);
  gap: 16px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-stages__rail {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 12px;
}

.p-stages__mark {
  display: grid;
  place-items: center;
  width: 22px;
  height: 22px;
  flex-shrink: 0;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--fg-faint);
}

.is-done .p-stages__mark {
  background: var(--fg);
  box-shadow: none;
  color: var(--surface);
}

.is-stopped .p-stages__mark {
  color: var(--err);
}

.p-stages__rail i {
  flex: 1;
  height: 1px;
  overflow: hidden;
  background: var(--line-strong);
}

.p-stages__rail b {
  display: block;
  height: 100%;
  background: var(--fg);
  transform-origin: left;
  transition: transform var(--dur-slow) var(--ease-out);
}

.p-stages strong {
  display: block;
  font-size: 14px;
  font-weight: 500;
}

.p-stages small {
  display: block;
  margin-top: 2px;
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--fg-faint);
}

.is-waiting strong,
.is-skipped strong {
  color: var(--fg-subtle);
}

@container (max-width: 560px) {
  .p-stages {
    grid-auto-flow: row;
    gap: 14px;
  }

  .p-stages li {
    display: grid;
    grid-template-columns: 22px minmax(0, 1fr);
    column-gap: 12px;
  }

  .p-stages__rail {
    grid-row: span 2;
    margin: 0;
  }

  .p-stages__rail i {
    display: none;
  }
}
</style>
