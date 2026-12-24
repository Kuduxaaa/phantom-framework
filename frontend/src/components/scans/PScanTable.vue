<script setup lang="ts">
/**
 * The scans of the vault as a run history, newest first: how each ended
 * (or how far it is), what it ran on, what ran, what it found, how long
 * it took and when. A row opens the scan; right click opens its menu
 * (`PScanRowMenu`).
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PSeverityMix from '@/components/molecules/PSeverityMix.vue'
import PScanRowMenu from './PScanRowMenu.vue'
import { LIVE } from '@/composables/useScanView'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { Finding, ScanRecord } from '@/types'
import { shortAge } from '@/utils/shortAge'
import { SCAN_ICON, enginesText, formatDuration, outcomeText, stagePercent } from '@/utils/scanView'

interface Props {
  scans: ScanRecord[]
}

defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const store = useScansStore()
const findings = useFindingsStore()

function percent(id: number): number {
  return Math.round(stagePercent(Object.entries(store.progress[id] ?? {}).map(([name, stage]) => ({ name, ...stage }))))
}

function found(scan: ScanRecord): Finding[] {
  return findings.items.filter((item) => item.scan_id === scan.id)
}

function started(scan: ScanRecord): string {
  try {
    const url = new URL(scan.url)

    return url.pathname === '/' && !url.search ? url.origin : `${url.origin}${url.pathname}`
  } catch {
    return scan.target_identifier || scan.url
  }
}
</script>

<template>
  <div class="p-stable">
    <div class="p-stable__cols" aria-hidden="true">
      <span>Run</span><span class="is-what">What ran</span><span class="is-found">Found</span><span class="is-took">Took</span><span class="is-when">When</span>
    </div>

    <PScanRowMenu v-for="scan in scans" :key="scan.id" v-slot="{ onKey }" :scan="scan" :height="58" @open="emit('open', scan.id)">
      <button type="button" class="p-stable__row" :title="scan.error_message ?? undefined" @click="emit('open', scan.id)" @keydown="onKey">
        <span class="p-stable__run">
          <span class="p-stable__state" :class="`is-${scan.status.toLowerCase()}`">
            <PRunningPulse v-if="LIVE.includes(scan.status)" :paused="scan.status === 'QUEUED'" />
            <PIcon v-else :name="SCAN_ICON[scan.status] ?? 'dot'" :size="13" />
          </span>
          <span class="p-stable__name">
            <strong>{{ started(scan) }}</strong>
            <small>#{{ scan.id }} · {{ LIVE.includes(scan.status) && percent(scan.id) ? `Running, ${percent(scan.id)}%` : scan.status.charAt(0) + scan.status.slice(1).toLowerCase() }}</small>
          </span>
        </span>
        <span class="is-what">{{ enginesText(scan.engines) }}</span>
        <span class="is-found">
          <PSeverityMix v-if="found(scan).length" :findings="found(scan)" />
          <template v-else-if="scan.status === 'COMPLETED'">{{ outcomeText(scan) }}</template>
          <template v-else>—</template>
        </span>
        <span class="is-took">{{ scan.duration_seconds === null ? '—' : formatDuration(scan.duration_seconds) }}</span>
        <span class="is-when">{{ shortAge(scan.completed_at ?? scan.created_at) }}</span>
        <i v-if="scan.status === 'RUNNING'" class="p-stable__bar" :style="{ transform: `scaleX(${percent(scan.id) / 100})` }" aria-hidden="true" />
      </button>
    </PScanRowMenu>
  </div>
</template>

<style scoped>
.p-stable {
  container-type: inline-size;
}

.p-stable__cols,
.p-stable__row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 190px 130px 80px 48px;
  align-items: center;
  gap: 16px;
  width: 100%;
  padding: 0 12px;
  text-align: left;
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  color: var(--fg-subtle);
}

.p-stable__cols {
  height: 32px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-stable__row {
  position: relative;
  min-height: 58px;
  border-top: 1px solid var(--line-soft);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-stable__row:hover {
  background: var(--hover);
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
  width: 26px;
  height: 26px;
  flex-shrink: 0;
  border-radius: 50%;
  background: var(--hover);
}

.p-stable__state.is-completed {
  color: var(--ok);
}

.p-stable__state.is-failed {
  color: var(--err);
}

.p-stable__name {
  display: grid;
  gap: 2px;
  min-width: 0;
}

.p-stable__name strong {
  overflow: hidden;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-stable__name small {
  font-size: 12px;
  color: var(--fg-faint);
}

.p-stable__bar {
  position: absolute;
  inset: auto 0 0;
  height: 2px;
  background: var(--ok);
  transform-origin: left;
  transition: transform var(--dur-slow) var(--ease-out);
}

.is-when {
  text-align: right;
}

@container (max-width: 760px) {
  .p-stable__cols,
  .p-stable__row {
    grid-template-columns: minmax(0, 1fr) auto 48px;
  }

  .is-what,
  .is-took {
    display: none;
  }
}

@container (max-width: 420px) {
  .p-stable__cols {
    display: none;
  }

  .p-stable__cols,
  .p-stable__row {
    gap: 10px;
    grid-template-columns: minmax(0, 1fr) auto 36px;
  }
}
</style>
