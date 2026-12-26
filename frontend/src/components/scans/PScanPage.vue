<script setup lang="ts">
/**
 * One scan: how it stands and what it covered in one line, the stages it goes through
 * with what it found by severity, what its research needs from the user,
 * and under them the scan at work with the site it found, its findings,
 * its research, what changed since an earlier scan, its log and its
 * setup. A running scan opens at work, a failed one on the log, a
 * finished one on its findings.
 */

import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PFindingSplit from '@/components/findings/PFindingSplit.vue'
import PTargetTabs from '@/components/targets/PTargetTabs.vue'
import PScanChanges from './PScanChanges.vue'
import PScanHero from './PScanHero.vue'
import PScanLive from './PScanLive.vue'
import PScanLog from './PScanLog.vue'
import PScanNotes from './PScanNotes.vue'
import PScanAsks from './PScanAsks.vue'
import PScanResearch from './PScanResearch.vue'
import PScanSetup from './PScanSetup.vue'
import PScanProgress from './PScanProgress.vue'
import { useScanResearch } from '@/composables/useScanResearch'
import { useScanTraffic } from '@/composables/useScanTraffic'
import type { ScanViewState } from '@/composables/useScanView'
import { t } from '@/i18n'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { ScanRecord } from '@/types'
import { scanFindings } from '@/utils/scanFindings'
import { scanStages } from '@/utils/scanStages'
import { nothingFound, scanFacts } from '@/utils/scanView'

type Tab = 'live' | 'findings' | 'research' | 'changes' | 'activity' | 'setup'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

const props = defineProps<Props>()

const route = useRoute()
const findings = useFindingsStore()
const scans = useScansStore()

const tab = ref<Tab>('findings')
const research = useScanResearch(() => props.scan)
const traffic = useScanTraffic(() => props.scan)

const found = computed(() => scanFindings(props.scan, findings.items))
const stages = computed(() => scanStages(props.scan, scans.progress[props.scan.id] ?? {}))
const facts = computed(() => scanFacts(props.scan))

const working = computed<boolean>(() => ['QUEUED', 'RUNNING', 'PAUSED'].includes(props.scan.status))

/**
 * A scan on an execution environment, or from before this was kept, has
 * nothing to show here.
 */
const watchable = computed<boolean>(() => traffic.data.value.sent > 0 || (working.value && !traffic.failed.value && !props.scan.environment_id))

const tabs = computed<{ id: Tab; label: string; count?: number }[]>(() => [
  ...(watchable.value ? [{ id: 'live' as const, label: t(working.value ? 'scans.live.tab' : 'scans.live.tabDone') }] : []),
  { id: 'findings', label: t('scans.page.findings'), count: found.value.length },
  ...(research.shown.value ? [{ id: 'research' as const, label: t('scans.research.tab'), count: research.data.value?.hypotheses.length }] : []),
  ...(props.scan.status === 'COMPLETED' ? [{ id: 'changes' as const, label: t('scans.page.changes') }] : []),
  { id: 'activity', label: t('scans.page.activity'), count: props.state.lines.value.length },
  { id: 'setup', label: t('scans.page.setup') },
])

watch(() => props.scan.status, (status, before) => {
  if (before === undefined || (['live', 'activity'].includes(tab.value) && status === 'COMPLETED')) {
    tab.value = working.value ? 'live' : status === 'COMPLETED' || (status === 'CANCELLED' && found.value.length) ? 'findings' : 'activity'
  }
}, { immediate: true })

watch(watchable, (value) => {
  if (!value && tab.value === 'live') {
    tab.value = 'activity'
  }
}, { immediate: true })

/**
 * A link can ask for the research, which is there once it is read.
 */
if (route.query.tab === 'research') {
  const stop = watch(research.shown, (value) => {
    if (value) {
      tab.value = 'research'
      queueMicrotask(() => stop())
    }
  }, { immediate: true })
}

function read(id: number): void {
  findings.inspect(id)
  tab.value = 'findings'
}
</script>

<template>
  <div class="p-scan">
    <div class="p-scan__inner">
      <div class="p-scan__top">
        <PBackLink to="/scans" :label="t('scans.page.back')" />
        <PScanHero :scan="scan" :state="state" :facts="facts" />
      </div>
      <PScanProgress :stages="stages" :findings="found" :paused="state.isPaused.value" risk />

      <PScanNotes :scan="scan" :state="state" />
      <PScanAsks v-if="research.data.value?.live" :research="research" />

      <PTargetTabs v-model="tab" :tabs="tabs" />

      <PScanLive
        v-if="tab === 'live'"
        :key="scan.id"
        :scan-id="scan.id"
        :traffic="traffic.data.value"
        :research="research.data.value"
        :stages="stages"
        :lines="state.lines.value"
        :live="state.isLive.value"
        :paused="state.isPaused.value"
        @research="tab = 'research'"
      />
      <template v-else-if="tab === 'findings'">
        <PFindingSplit v-if="found.length" :findings="found" />
        <p v-else class="p-block__empty">{{ nothingFound(scan) }}</p>
      </template>
      <PScanResearch v-else-if="tab === 'research'" :research="research" />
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
  gap: 18px;
  max-width: 1240px;
  margin: 0 auto;
  padding: 24px 48px 56px;
}

.p-scan__top {
  display: grid;
  gap: 8px;
}

.p-scan__log {
  flex: none;
  height: clamp(320px, 60vh, 720px);
}

@container (max-width: 820px) {
  .p-scan__inner {
    padding: 20px 24px 40px;
  }
}

@container (max-width: 480px) {
  .p-scan__inner {
    padding: 20px 16px 32px;
  }
}
</style>
