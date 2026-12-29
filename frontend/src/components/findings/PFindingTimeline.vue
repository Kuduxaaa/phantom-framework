<script setup lang="ts">
/**
 * What happened to a finding: when it was recorded, reported and last
 * updated, and every change of status, severity, CVSS and severity
 * rationale with who made it and the values before and after, newest
 * first (`GET /findings/{id}/history`).
 */

import { computed, ref, watch } from 'vue'
import { findingsApi } from '@/api/resources'
import type { FindingChange } from '@/api/types'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Finding } from '@/types'
import { changeEvent, findingTimeline } from '@/utils/findingView'
import { fmtRel } from '@/utils/time'

interface Props {
  finding: Finding
}

const props = defineProps<Props>()

const workspace = useWorkspaceStore()
const changes = ref<FindingChange[]>([])

watch(() => [props.finding.id, props.finding.updated_at?.getTime()], async () => {
  changes.value = !workspace.ready ? [] : await findingsApi.history(props.finding.id).catch(() => [])
}, { immediate: true })

const events = computed(() => [...findingTimeline(props.finding), ...changes.value.map(changeEvent)].sort((a, b) => b.at.getTime() - a.at.getTime()))
</script>

<template>
  <ol class="p-finding-timeline">
    <li v-for="(event, index) in events" :key="index">
      <span class="p-finding-timeline__rail"><span /></span>
      <div>
        <strong>{{ event.text }}</strong>
        <span>{{ event.who }} · {{ fmtRel(event.at) }} · {{ event.at.toLocaleString() }}</span>
      </div>
    </li>
  </ol>
</template>

<style scoped>
.p-finding-timeline {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-finding-timeline li {
  display: grid;
  grid-template-columns: 14px minmax(0, 1fr);
  gap: 12px;
}

.p-finding-timeline__rail {
  position: relative;
  display: flex;
  justify-content: center;
}

.p-finding-timeline__rail::before {
  content: '';
  position: absolute;
  top: 0;
  bottom: 0;
  width: 1px;
  background: var(--line);
}

.p-finding-timeline li:first-child .p-finding-timeline__rail::before {
  top: 9px;
}

.p-finding-timeline li:last-child .p-finding-timeline__rail::before {
  bottom: calc(100% - 9px);
}

.p-finding-timeline__rail span {
  position: relative;
  width: 7px;
  height: 7px;
  margin-top: 6px;
  border-radius: 50%;
  background: var(--fg-subtle);
  box-shadow: 0 0 0 3px var(--surface);
}

.p-finding-timeline li:first-child .p-finding-timeline__rail span {
  background: var(--accent);
}

.p-finding-timeline li div {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding-bottom: 18px;
}

.p-finding-timeline strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-finding-timeline li div span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
