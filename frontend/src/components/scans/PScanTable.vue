<script setup lang="ts">
/**
 * The earlier scans as a run history, newest first: how each ended (or
 * how far it is) and where it began, what it found as a bar measured
 * against the run that found most, and when it ran and for how long. A row
 * opens the scan; right click opens its menu (`PScanRowMenu`).
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PSeverityMix from '@/components/molecules/PSeverityMix.vue'
import PScanRowMenu from './PScanRowMenu.vue'
import { LIVE } from '@/composables/useScanView'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { Finding, ScanRecord } from '@/types'
import { severityMix } from '@/utils/findingGroups'
import { scanFindings } from '@/utils/scanFindings'
import { fmtRel } from '@/utils/time'
import { SCAN_ICON, enginesText, formatDuration, outcomeText, scanOrigin, stagePercent } from '@/utils/scanView'

interface Props {
  scans: ScanRecord[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const store = useScansStore()
const findings = useFindingsStore()

interface Row {
  scan:  ScanRecord
  found: Finding[]
  live:  boolean
}

const rows = computed<Row[]>(() => props.scans.map((scan) => ({ scan, found: scanFindings(scan, findings.items), live: LIVE.includes(scan.status) })))
const most = computed<number>(() => Math.max(1, ...rows.value.map((row) => row.found.length)))

function percent(id: number): number {
  return Math.round(stagePercent(Object.entries(store.progress[id] ?? {}).map(([name, stage]) => ({ name, ...stage }))))
}

function said({ scan, live }: Row): string {
  const status = scan.status.charAt(0) + scan.status.slice(1).toLowerCase()

  return [`#${scan.id}`, enginesText(scan.engines), live && percent(scan.id) ? `${status}, ${percent(scan.id)}%` : scan.status === 'COMPLETED' ? '' : status].filter(Boolean).join(' · ')
}
</script>

<template>
  <div class="p-stable">
    <PScanRowMenu v-for="row in rows" :key="row.scan.id" v-slot="{ onKey }" :scan="row.scan" :height="68" @open="emit('open', row.scan.id)">
      <button type="button" class="p-stable__row" :title="row.scan.error_message ?? undefined" @click="emit('open', row.scan.id)" @keydown="onKey">
        <span class="p-stable__run">
          <span class="p-stable__state" :class="`is-${row.scan.status.toLowerCase()}`">
            <PRunningPulse v-if="row.live" :paused="row.scan.status !== 'RUNNING'" />
            <PIcon v-else :name="SCAN_ICON[row.scan.status] ?? 'dot'" :size="12" />
          </span>
          <span class="p-stable__pair">
            <strong>{{ scanOrigin(row.scan) }}</strong>
            <small>{{ said(row) }}</small>
          </span>
        </span>

        <span class="p-stable__found">
          <template v-if="row.found.length">
            <span class="p-stable__track" aria-hidden="true">
              <span :style="{ width: `${(row.found.length / most) * 100}%` }">
                <i v-for="part in severityMix(row.found)" :key="part.severity" :style="{ flexGrow: part.count, background: `var(--sev-${part.severity.toLowerCase()})` }" />
              </span>
            </span>
            <PSeverityMix :findings="row.found" />
          </template>
          <template v-else>
            <span class="p-stable__track" aria-hidden="true" />
            <small>{{ row.live ? 'Nothing yet' : outcomeText(row.scan) }}</small>
          </template>
        </span>

        <span class="p-stable__pair is-when">
          <span>{{ fmtRel(row.scan.completed_at ?? row.scan.created_at) }}</span>
          <small>{{ row.scan.duration_seconds === null ? '—' : formatDuration(row.scan.duration_seconds) }}</small>
        </span>
      </button>
    </PScanRowMenu>
  </div>
</template>

<style scoped>
.p-stable {
  container-type: inline-size;
  overflow: hidden;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-stable > * + * {
  border-top: 1px solid var(--line-soft);
}

.p-stable__row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) 110px;
  align-items: center;
  gap: 24px;
  width: 100%;
  min-height: 68px;
  padding: 0 24px;
  text-align: left;
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-stable__row:hover {
  background: var(--hover);
}

.p-stable__row:focus-visible {
  outline-offset: -2px;
}

.p-stable__run {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.p-stable__state {
  display: grid;
  place-items: center;
  width: 22px;
  height: 22px;
  flex-shrink: 0;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--fg-subtle);
}

.p-stable__state.is-failed {
  color: var(--err);
}

.p-stable__pair {
  display: grid;
  gap: 3px;
  min-width: 0;
}

.p-stable__pair strong {
  overflow: hidden;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-stable small {
  overflow: hidden;
  font-size: 12.5px;
  color: var(--fg-faint);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-stable__found {
  display: grid;
  gap: 9px;
  min-width: 0;
}

.p-stable__track {
  display: block;
  height: 4px;
  overflow: hidden;
  border-radius: 999px;
  background: var(--fill-2);
}

.p-stable__track > span {
  display: flex;
  gap: 2px;
  height: 100%;
  overflow: hidden;
  border-radius: 999px;
  transition: width var(--dur-slow) var(--ease-out);
}

.p-stable__track i {
  flex: 1 1 0;
  min-width: 4px;
}

.is-when {
  text-align: right;
}

@container (max-width: 640px) {
  .p-stable__row {
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 12px 16px;
    padding: 14px 16px;
  }

  .p-stable__found {
    grid-column: 1 / -1;
    grid-row: 2;
  }
}
</style>
