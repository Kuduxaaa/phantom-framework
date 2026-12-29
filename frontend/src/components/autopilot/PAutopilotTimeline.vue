<script setup lang="ts">
/**
 * What a run did, oldest first: the stage it was in and what happened.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { AutopilotTimelineEntry } from '@/api/autopilotTypes'
import { fmtRel } from '@/utils/time'

interface Props {
  entries: AutopilotTimelineEntry[]
}

defineProps<Props>()

const STAGE_ICON = { scan: 'scan', verify: 'check', report: 'report', done: 'check' } as const
</script>

<template>
  <ol class="p-aptimeline">
    <li v-for="(entry, index) in entries" :key="index">
      <span class="p-aptimeline__mark"><PIcon :name="STAGE_ICON[entry.stage]" :size="11" /></span>
      <span>
        <strong>{{ entry.message }}</strong>
        <time>{{ fmtRel(new Date(entry.ts)) }}</time>
      </span>
    </li>
  </ol>
</template>

<style scoped>
.p-aptimeline {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-aptimeline li {
  position: relative;
  display: grid;
  grid-template-columns: 20px minmax(0, 1fr);
  gap: 12px;
  padding-bottom: 18px;
}

.p-aptimeline li:not(:last-child)::before {
  content: '';
  position: absolute;
  top: 20px;
  left: 9px;
  width: 1px;
  height: calc(100% - 20px);
  background: var(--line);
}

.p-aptimeline li:last-child {
  padding-bottom: 0;
}

.p-aptimeline__mark {
  display: grid;
  z-index: 1;
  place-items: center;
  width: 20px;
  height: 20px;
  border-radius: 50%;
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--fg-faint);
}

.p-aptimeline strong {
  display: block;
  overflow-wrap: anywhere;
  font-size: var(--t-base);
  font-weight: 400;
  line-height: 1.5;
  color: var(--fg);
}

.p-aptimeline time {
  display: block;
  margin-top: 2px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
