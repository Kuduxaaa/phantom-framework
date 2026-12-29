<script setup lang="ts">
/**
 * One scan as a workspace that fills the window: a line that says which
 * scan it is and how it stands, its stages while it works, what its
 * research needs from the user, and the tabs. Under them its findings
 * with what the scan left out, its coverage, the site it found, its
 * research, what changed since an earlier scan, its log and its setup. A
 * running scan opens at work, a failed one on the log, a finished one on
 * its findings.
 */

import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PFindingSplit from '@/components/findings/PFindingSplit.vue'
import PTargetTabs, { type TargetTab } from '@/components/targets/PTargetTabs.vue'
import PScanAsks from './PScanAsks.vue'
import PScanChanges from './PScanChanges.vue'
import PScanCoverage from './PScanCoverage.vue'
import PScanEmpty from './PScanEmpty.vue'
import PScanHero from './PScanHero.vue'
import PScanLive from './PScanLive.vue'
import PScanLog from './PScanLog.vue'
import PScanMissed from './PScanMissed.vue'
import PScanSession from './PScanSession.vue'
import PScanResearch from './PScanResearch.vue'
import PScanSetup from './PScanSetup.vue'
import PScanStages from './PScanStages.vue'
import { useScanResearch } from '@/composables/useScanResearch'
import { useScanTraffic } from '@/composables/useScanTraffic'
import type { ScanViewState } from '@/composables/useScanView'
import { t } from '@/i18n'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import type { ScanRecord } from '@/types'
import { severityMix } from '@/utils/findingGroups'
import { scanGaps } from '@/utils/scanCoverage'
import { scanFindings } from '@/utils/scanFindings'
import { scanStages } from '@/utils/scanStages'

type Tab = 'live' | 'findings' | 'coverage' | 'research' | 'changes' | 'activity' | 'setup'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

const props = defineProps<Props>()

const LONG_LIST = 3

const route = useRoute()
const findings = useFindingsStore()
const scans = useScansStore()

const tab = ref<Tab>('findings')
const changing = ref<boolean>(false)
const research = useScanResearch(() => props.scan)
const traffic = useScanTraffic(() => props.scan)

const found = computed(() => scanFindings(props.scan, findings.items))
const stages = computed(() => scanStages(props.scan, scans.progress[props.scan.id] ?? {}))
const gaps = computed(() => scanGaps(props.scan))

const working = computed<boolean>(() => ['QUEUED', 'RUNNING', 'PAUSED'].includes(props.scan.status))

/**
 * Why the scan waits for a new session, while it does.
 */
const lost = computed<string>(() => (props.state.isPaused.value ? String(props.scan.summary.session_lost ?? '') : ''))

/**
 * A scan on an execution environment, or from before this was kept, has
 * nothing to show here.
 */
const watchable = computed<boolean>(() => traffic.data.value.sent > 0 || (working.value && !traffic.failed.value && !props.scan.environment_id))

const tabs = computed<TargetTab<Tab>[]>(() => {
  const site: TargetTab<Tab>[] = watchable.value ? [{ id: 'live', label: t(working.value ? 'scans.live.tab' : 'scans.live.tabDone') }] : []

  return [
    ...(working.value ? site : []),
    { id: 'findings', label: t('scans.page.findings'), count: found.value.length, mark: severityMix(found.value)[0]?.severity },
    ...(working.value && !gaps.value.length ? [] : [{ id: 'coverage' as const, label: t('coverage.tab'), count: gaps.value.length || undefined, warn: true }]),
    ...(working.value ? [] : site),
    ...(research.shown.value ? [{ id: 'research' as const, label: t('scans.research.tab'), count: research.data.value?.hypotheses.length }] : []),
    ...(props.scan.status === 'COMPLETED' ? [{ id: 'changes' as const, label: t('scans.page.changes') }] : []),
    { id: 'activity', label: t('scans.page.activity'), count: props.state.lines.value.length },
    { id: 'setup', label: t('scans.page.setup') },
  ]
})

const reading = computed<boolean>(() => tab.value === 'findings' && found.value.length > 0)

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
    <div class="p-scan__sheet">
      <div class="p-scan__head">
        <PScanHero :scan="scan" :state="state" :limited="gaps.length > 0 && scan.status === 'COMPLETED'" @session="changing = !changing" />
        <PScanStages v-if="working" class="p-scan__stages" :stages="stages" :paused="state.isPaused.value" slim />
        <p v-if="scan.error_message" class="p-scan__error" role="note">{{ scan.error_message }}</p>
        <PScanSession v-if="working && (changing || lost)" :key="scan.id" :scan-id="scan.id" :lost="lost" @done="changing = false" />
        <PScanAsks v-if="research.data.value?.live" class="p-scan__asks" :research="research" />
        <div class="p-scan__tabs"><PTargetTabs v-model="tab" :tabs="tabs" /></div>
      </div>

      <PFindingSplit v-if="reading" class="p-scan__panes" :findings="found">
        <template v-if="gaps.length" #foot>
          <PScanMissed :key="scan.id" :scan="scan" :gaps="gaps" :closed="found.length > LONG_LIST" @activity="tab = 'activity'" />
        </template>
      </PFindingSplit>

      <div v-else class="p-scan__body" :class="{ 'is-log': tab === 'activity' }">
        <PScanEmpty v-if="tab === 'findings'" :scan="scan" :gaps="gaps" :stages="stages" :working="working" @activity="tab = 'activity'" />
        <PScanCoverage v-else-if="tab === 'coverage'" :scan="scan" :gaps="gaps" :stages="stages" @activity="tab = 'activity'" />
        <PScanLive
          v-else-if="tab === 'live'"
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
        <PScanResearch v-else-if="tab === 'research'" class="p-scan__column" :research="research" />
        <PScanChanges v-else-if="tab === 'changes'" class="p-scan__column" :scan="scan" @open="read" />
        <PScanLog v-else-if="tab === 'activity'" :lines="state.lines.value" :live="state.isLive.value" :scan-id="scan.id" />
        <PScanSetup v-else :scan="scan" />
      </div>
    </div>
  </div>
</template>

<style scoped src="./scan-page.css"></style>
