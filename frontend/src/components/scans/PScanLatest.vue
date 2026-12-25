<script setup lang="ts">
/**
 * The scan that runs now, or else the newest one, as the card the Scans
 * page opens with: its stages, what it found and the risk. The whole card
 * opens the scan; right click opens its menu (`PScanRowMenu`).
 */

import { computed } from 'vue'
import PRiskMeter from '@/components/atoms/PRiskMeter.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PSeverityBar from '@/components/molecules/PSeverityBar.vue'
import PScanRowMenu from './PScanRowMenu.vue'
import PScanStages from './PScanStages.vue'
import { LIVE } from '@/composables/useScanView'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { ScanRecord } from '@/types'
import { scanFindings } from '@/utils/scanFindings'
import { scanStages } from '@/utils/scanStages'
import { fmtRel } from '@/utils/time'
import { counted, formatDuration, scanOrigin } from '@/utils/scanView'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const scans = useScansStore()
const findings = useFindingsStore()

const live = computed<boolean>(() => LIVE.includes(props.scan.status))
const found = computed(() => scanFindings(props.scan, findings.items))
const stages = computed(() => scanStages(props.scan, scans.progress[props.scan.id] ?? {}))

const line = computed<string>(() => {
  const { scan } = props
  const crawler = scan.summary.crawler as { pages_crawled?: number } | undefined

  return [
    `#${scan.id}`,
    live.value ? '' : fmtRel(scan.completed_at ?? scan.created_at),
    crawler ? `${counted(crawler.pages_crawled ?? 0, 'address', 'addresses')} read` : '',
    scan.duration_seconds === null ? '' : formatDuration(scan.duration_seconds),
  ].filter(Boolean).join(' · ')
})
</script>

<template>
  <PScanRowMenu v-slot="{ onKey }" :scan="scan" :height="96" @open="emit('open', scan.id)">
    <article class="p-latest">
      <header>
        <div>
          <p class="p-latest__state" :class="`is-${scan.status.toLowerCase()}`">
            <PRunningPulse v-if="live" :paused="scan.status !== 'RUNNING'" />
            {{ live ? scan.status.charAt(0) + scan.status.slice(1).toLowerCase() : scan.status === 'COMPLETED' ? 'Latest run' : `Latest run ${scan.status.toLowerCase()}` }}
          </p>
          <h2><button type="button" @click="emit('open', scan.id)" @keydown="onKey">{{ scanOrigin(scan) }}</button></h2>
          <p class="p-latest__line">{{ line }}</p>
        </div>
        <PRiskMeter v-if="found.length || scan.status === 'COMPLETED'" :findings="found" />
      </header>

      <PScanStages :stages="stages" />

      <PSeverityBar v-if="found.length || scan.status === 'COMPLETED'" class="p-latest__found" :findings="found" />
      <p v-else-if="scan.error_message" class="p-latest__error">{{ scan.error_message }}</p>
    </article>
  </PScanRowMenu>
</template>

<style scoped>
.p-latest {
  container-type: inline-size;
  position: relative;
  padding: 24px;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: background-color var(--dur) var(--ease), box-shadow var(--dur) var(--ease);
}

.p-latest:hover {
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-latest header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
  margin-bottom: 28px;
}

.p-latest header > div {
  min-width: 0;
}

.p-latest p {
  margin: 0;
}

.p-latest__state {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12.5px;
  color: var(--fg-subtle);
}

.p-latest__state.is-failed {
  color: var(--err);
}

.p-latest h2 {
  margin: 6px 0 4px;
  font-size: 20px;
  font-weight: 500;
  line-height: 1.3;
}

.p-latest h2 button {
  overflow-wrap: anywhere;
  text-align: left;
  color: var(--fg);
}

.p-latest h2 button::after {
  content: '';
  position: absolute;
  inset: 0;
  border-radius: var(--r-4);
}

.p-latest h2 button:focus-visible {
  outline: none;
}

.p-latest h2 button:focus-visible::after {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}

.p-latest__line {
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-latest__found {
  margin-top: 24px;
  padding-top: 24px;
  border-top: 1px solid var(--line-soft);
}

.p-latest .p-latest__error {
  margin-top: 20px;
  font-size: 13px;
  color: var(--err);
}

@container (max-width: 560px) {
  .p-latest header {
    flex-direction: column;
    gap: 14px;
  }
}
</style>
