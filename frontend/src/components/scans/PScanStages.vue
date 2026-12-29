<script setup lang="ts">
/**
 * The stages of a scan from left to right as one line that fills up, each
 * with how far it is or what it did. A finished scan keeps them, so it
 * shows what was done and what was left out. Where there is no room for a
 * column each, `slim` names only the stage at work.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import { t } from '@/i18n'
import type { ScanStage } from '@/utils/scanStages'

interface Props {
  stages:  ScanStage[]
  paused?: boolean
  slim?:   boolean
}

defineProps<Props>()

function filled(stage: ScanStage): number {
  return stage.state === 'done' ? 1 : stage.state === 'running' ? Math.max(stage.share, 0.02) : stage.share
}
</script>

<template>
  <ol class="p-stages" :class="{ 'is-slim': slim }" :style="{ '--stages': stages.length }">
    <li v-for="stage in stages" :key="stage.name" :class="[`is-${stage.state}`, { 'is-paused': paused }]">
      <i class="p-stages__track" aria-hidden="true"><b :style="{ transform: `scaleX(${filled(stage)})` }" /></i>
      <p class="p-stages__head">
        <strong>{{ stage.title }}</strong>
        <span v-if="stage.state === 'done'" class="p-stages__state"><PIcon name="check" :size="13" /><span class="sr-only">{{ t('scans.stage.done') }}</span></span>
        <span v-else-if="stage.state === 'running'" class="p-stages__state">{{ paused ? t('scans.stage.paused') : stage.share ? `${Math.floor(stage.share * 100)}%` : t('scans.stage.running') }}</span>
        <span v-else class="p-stages__state">{{ t(`scans.stage.${stage.state}`) }}</span>
      </p>
      <small :title="stage.hint ?? stage.text">{{ stage.text }}</small>
    </li>
  </ol>
</template>

<style scoped>
.p-stages {
  display: grid;
  grid-auto-flow: column;
  grid-auto-columns: minmax(0, 1fr);
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-stages li {
  min-width: 0;
  color: var(--fg);
}

.p-stages__track {
  display: block;
  height: 3px;
  margin-bottom: 10px;
  overflow: hidden;
  border-radius: var(--r-full);
  background: var(--fill-2);
}

.p-stages__track b {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: var(--fg);
  transform-origin: left;
  transition: transform var(--dur-slow) var(--ease-out);
}

.is-running:not(.is-paused) .p-stages__track b {
  animation: p-stage-breathe 2s var(--ease-in-out) infinite;
}

.is-running.is-paused .p-stages__track b {
  background: var(--fg-subtle);
}

.is-stopped .p-stages__track b {
  background: var(--err);
}

@keyframes p-stage-breathe {
  50% {
    opacity: 0.5;
  }
}

@media (prefers-reduced-motion: reduce) {
  .is-running .p-stages__track b {
    animation: none !important;
  }
}

.p-stages__head {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  padding-right: 14px;
}

.p-stages strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-md);
  font-weight: 500;
}

.p-stages__state {
  display: inline-flex;
  flex-shrink: 0;
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.is-running .p-stages__state {
  color: var(--fg-muted);
}

.is-stopped .p-stages__state {
  color: var(--err);
}

.p-stages small {
  display: block;
  margin-top: 2px;
  margin-right: 14px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
  line-height: 1.45;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.is-waiting strong,
.is-skipped strong {
  font-weight: 400;
  color: var(--fg-subtle);
}

@container (max-width: 560px) {
  .p-stages {
    grid-auto-flow: row;
    gap: 18px;
  }

  .p-stages.is-slim {
    grid-auto-flow: row;
    grid-template-columns: repeat(var(--stages), minmax(0, 1fr));
    gap: 0 4px;
  }

  .p-stages.is-slim li {
    display: contents;
  }

  .p-stages.is-slim .p-stages__track {
    grid-row: 1;
  }

  .p-stages.is-slim :is(.p-stages__head, small) {
    display: none;
  }

  .p-stages.is-slim .is-running :is(.p-stages__head, small) {
    display: flex;
    grid-column: 1 / -1;
  }

  .p-stages.is-slim .is-running small {
    display: block;
  }
}
</style>
