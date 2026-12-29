<script setup lang="ts">
/**
 * How far a scan is and what it has found: its stages, and beside them
 * the number of findings with how many there are of each severity, and
 * the risk they make when `risk` is set.
 */

import { computed } from 'vue'
import PRiskMeter from '@/components/atoms/PRiskMeter.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import type { Finding, Severity } from '@/types'
import { severityMix } from '@/utils/findingGroups'
import type { ScanStage } from '@/utils/scanStages'
import { t, tn } from '@/i18n'
import PScanStages from './PScanStages.vue'

interface Props {
  stages:   ScanStage[]
  findings: Pick<Finding, 'severity' | 'status'>[]
  paused?:  boolean
  risk?:    boolean
}

const props = defineProps<Props>()

const underway = computed<boolean>(() => props.stages.some((stage) => stage.state === 'running' || stage.state === 'waiting'))
const mix = computed(() => severityMix(props.findings))
</script>

<template>
  <div class="p-progress">
    <PScanStages slim :stages="stages" :paused="paused" />

    <div class="p-progress__found">
      <p :class="{ 'is-none': !findings.length }">
        {{ findings.length ? tn('scans.page.found', findings.length) : underway ? t('scans.page.foundSoon') : t('scans.page.foundNone') }}
        <PRiskMeter v-if="risk && findings.length" :findings="findings" />
      </p>
      <ul v-if="mix.length">
        <li v-for="part in mix" :key="part.severity">
          <PSeverityMark :level="part.severity" />
          <b>{{ part.count }}</b>
          <span>{{ t(`menus.enums.${part.severity.toLowerCase() as Lowercase<Severity>}`).toLowerCase() }}</span>
        </li>
      </ul>
    </div>
  </div>
</template>

<style scoped>
.p-progress {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 40px;
}

.p-progress__found {
  min-width: 132px;
  padding-top: 13px;
}

.p-progress__found p {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
  margin: 0;
  font-size: var(--t-md);
  font-weight: 500;
  font-variant-numeric: tabular-nums;
}

.p-progress__found .is-none {
  font-weight: 400;
  color: var(--fg-faint);
}

.p-progress__found ul {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 16px;
  margin: 3px 0 0;
  padding: 0;
  list-style: none;
  font-size: var(--t-base);
  line-height: 1.45;
}

.p-progress__found li {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--fg-faint);
}

.p-progress__found b {
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

@container (max-width: 820px) {
  .p-progress {
    grid-template-columns: minmax(0, 1fr);
    gap: 20px;
  }

  .p-progress__found {
    padding-top: 0;
  }
}
</style>
