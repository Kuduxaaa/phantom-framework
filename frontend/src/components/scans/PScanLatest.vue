<script setup lang="ts">
/**
 * The scan that runs now, or else the newest one, as the card the Scans
 * page opens with: its address and how it stands in one row, its stages,
 * what it found and the risk, in the colour of the worst finding. The
 * whole card opens the scan; right click opens its menu (`PScanRowMenu`).
 */

import { computed } from 'vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PScanRowMenu from './PScanRowMenu.vue'
import PScanProgress from './PScanProgress.vue'
import { LIVE } from '@/composables/useScanView'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { ScanRecord } from '@/types'
import { severityMix } from '@/utils/findingGroups'
import { scanFindings } from '@/utils/scanFindings'
import { scanStages } from '@/utils/scanStages'
import { fmtRel } from '@/utils/time'
import { formatDuration, outcomeText, scanOrigin } from '@/utils/scanView'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const scans = useScansStore()
const findings = useFindingsStore()

const live = computed<boolean>(() => LIVE.includes(props.scan.status))
const found = computed(() => scanFindings(props.scan, findings.items))
const address = computed<string[]>(() => scanOrigin(props.scan).split(/(?<=^https?:\/\/)/))
const tone = computed<string>(() => (found.value.length ? `var(--sev-${severityMix(found.value)[0]!.severity.toLowerCase()})` : 'transparent'))
const stages = computed(() => scanStages(props.scan, scans.progress[props.scan.id] ?? {}))

const line = computed<string>(() => {
  const { scan } = props

  return [
    `#${scan.id}`,
    live.value ? '' : fmtRel(scan.completed_at ?? scan.created_at),
    scan.duration_seconds === null ? '' : formatDuration(scan.duration_seconds),
  ].filter(Boolean).join(' · ')
})
</script>

<template>
  <PScanRowMenu v-slot="{ onKey }" :scan="scan" :height="96" @open="emit('open', scan.id)">
    <article class="p-latest" :style="{ '--tone': tone }">
      <header>
        <h2><button type="button" @click="emit('open', scan.id)" @keydown="onKey"><template v-if="address.length > 1"><span>{{ address[0] }}</span>{{ address[1] }}</template><template v-else>{{ address[0] }}</template></button></h2>
        <p class="p-latest__line">
          <span class="p-latest__state" :class="`is-${scan.status.toLowerCase()}`">
            <PRunningPulse v-if="live" :paused="scan.status !== 'RUNNING'" />
            {{ outcomeText(scan) }}
          </span>
          · {{ line }}
        </p>
      </header>

      <PScanProgress :stages="stages" :findings="found" :paused="scan.status === 'PAUSED'" risk />

      <p v-if="scan.error_message && !found.length" class="p-latest__error">{{ scan.error_message }}</p>
    </article>
  </PScanRowMenu>
</template>

<style scoped>
.p-latest {
  container-type: inline-size;
  position: relative;
  padding: 24px 26px;
  border-radius: var(--r-4);
  background: radial-gradient(ellipse 75% 190% at 100% 0, color-mix(in srgb, var(--tone) 11%, transparent), transparent) var(--fill-1);
  box-shadow: inset 0 0 0 1px var(--line-soft);
  transition: box-shadow var(--dur) var(--ease);
}

.p-latest:hover {
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-latest header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 24px;
  margin-bottom: 24px;
}

.p-latest p {
  margin: 0;
}

.p-latest__state {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--fg-subtle);
}

.p-latest__state.is-failed {
  color: var(--err);
}

.p-latest h2 {
  min-width: 0;
  margin: 0;
  font-size: var(--t-2xl);
  font-weight: 500;
  letter-spacing: -0.025em;
  line-height: 1.25;
}

.p-latest h2 span {
  color: var(--fg-faint);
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
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-latest .p-latest__error {
  margin-top: 12px;
  font-size: var(--t-base);
  color: var(--err);
}

@container (max-width: 560px) {
  .p-latest header {
    flex-direction: column;
    gap: 4px;
    margin-bottom: 18px;
  }

  .p-latest h2 {
    font-size: var(--t-2xl);
  }
}
</style>
