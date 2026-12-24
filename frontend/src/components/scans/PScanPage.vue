<script setup lang="ts">
/**
 * One scan: how it stands in a line of facts, the stages it goes through
 * with what it found by severity, and under them its findings, what
 * changed since an earlier scan, its log and its setup. A running or
 * failed scan opens on the log, a finished one on its findings.
 */

import { computed, ref, watch } from 'vue'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PRiskMeter from '@/components/atoms/PRiskMeter.vue'
import PFindingSplit from '@/components/findings/PFindingSplit.vue'
import PSeverityBar from '@/components/molecules/PSeverityBar.vue'
import PTargetTabs from '@/components/targets/PTargetTabs.vue'
import PScanChanges from './PScanChanges.vue'
import PScanHero from './PScanHero.vue'
import PScanLog from './PScanLog.vue'
import PScanNotes from './PScanNotes.vue'
import PScanSetup from './PScanSetup.vue'
import PScanStages from './PScanStages.vue'
import type { ScanViewState } from '@/composables/useScanView'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { ScanRecord } from '@/types'
import { scanFindings } from '@/utils/scanFindings'
import { scanStages } from '@/utils/scanStages'
import { nothingFound, scanFacts } from '@/utils/scanView'

type Tab = 'findings' | 'changes' | 'activity' | 'setup'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

const props = defineProps<Props>()

const findings = useFindingsStore()
const scans = useScansStore()

const tab = ref<Tab>('findings')

const found = computed(() => scanFindings(props.scan, findings.items))
const stages = computed(() => scanStages(props.scan, scans.progress[props.scan.id] ?? {}))
const facts = computed(() => scanFacts(props.scan))

const tabs = computed<{ id: Tab; label: string; count?: number }[]>(() => [
  { id: 'findings', label: 'Findings', count: found.value.length },
  ...(props.scan.status === 'COMPLETED' ? [{ id: 'changes' as const, label: 'Changes' }] : []),
  { id: 'activity', label: 'Activity', count: props.state.lines.value.length },
  { id: 'setup', label: 'Setup' },
])

watch(() => props.scan.status, (status, before) => {
  if (before === undefined || (tab.value === 'activity' && status === 'COMPLETED')) {
    tab.value = status === 'COMPLETED' || (status === 'CANCELLED' && found.value.length) ? 'findings' : 'activity'
  }
}, { immediate: true })

function read(id: number): void {
  findings.inspect(id)
  tab.value = 'findings'
}
</script>

<template>
  <div class="p-scan">
    <div class="p-scan__inner">
      <PBackLink to="/scans" label="Scans" />
      <PScanHero :scan="scan" :state="state" />

      <dl v-if="facts.length" class="p-scan__facts">
        <div v-for="fact in facts" :key="fact.label" :title="fact.hint">
          <dt>{{ fact.label }}</dt>
          <dd>{{ fact.value }}<small v-if="fact.warn">{{ fact.hint }}</small></dd>
        </div>
        <div v-if="found.length" class="is-risk">
          <dt>Risk</dt>
          <dd><PRiskMeter :findings="found" /></dd>
        </div>
      </dl>

      <section class="p-scan__card">
        <PScanStages :stages="stages" />
        <PSeverityBar v-if="found.length" class="p-scan__mix" :findings="found" />
      </section>

      <PScanNotes :scan="scan" :state="state" />

      <PTargetTabs v-model="tab" :tabs="tabs" />

      <template v-if="tab === 'findings'">
        <PFindingSplit v-if="found.length" :findings="found" />
        <p v-else class="p-block__empty">{{ nothingFound(scan) }}</p>
      </template>
      <PScanChanges v-else-if="tab === 'changes'" :scan="scan" @open="read" />
      <PScanLog v-else-if="tab === 'activity'" class="p-scan__log" :lines="state.lines.value" :live="state.isLive.value" :scan-id="scan.id" />
      <PScanSetup v-else :scan="scan" />
    </div>
  </div>
</template>

<style scoped>
.p-scan {
  flex: 1;
  min-height: 0;
  overflow: auto;
  container-type: inline-size;
}

.p-scan__inner {
  display: flex;
  flex-direction: column;
  gap: 24px;
  max-width: 1240px;
  margin: 0 auto;
  padding: 40px 48px 56px;
}

.p-scan__facts {
  display: flex;
  flex-wrap: wrap;
  gap: 16px 36px;
  margin: 0;
}

.p-scan__facts dt {
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-scan__facts dd {
  margin: 4px 0 0;
  font-size: 14px;
  font-variant-numeric: tabular-nums;
}

.p-scan__facts small {
  margin-left: 8px;
  font-size: 12.5px;
  color: var(--warn);
}

.p-scan__facts .is-risk {
  margin-left: auto;
}

.p-scan__card {
  padding: 24px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-scan__mix {
  margin-top: 24px;
  padding-top: 20px;
  border-top: 1px solid var(--line-soft);
}

.p-scan__log {
  flex: none;
  height: clamp(320px, 60vh, 720px);
}

@container (max-width: 820px) {
  .p-scan__inner {
    padding: 28px 24px 40px;
  }

  .p-scan__facts .is-risk {
    margin-left: 0;
  }
}

@container (max-width: 480px) {
  .p-scan__inner {
    gap: 22px;
    padding: 20px 16px 32px;
  }

  .p-scan__card {
    padding: 18px 16px;
  }
}
</style>
