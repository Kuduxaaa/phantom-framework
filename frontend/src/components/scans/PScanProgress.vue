<script setup lang="ts">
/**
 * Where a scan stands: overall progress, each engine stage, findings by
 * severity while it runs; afterwards only what went wrong, refused
 * out-of-scope hosts and why it failed.
 */

import { computed } from 'vue'
import type { ScanViewState } from '@/composables/useScanView'
import PScanStages from './PScanStages.vue'
import type { ScanRecord } from '@/types'
import { MATCH_SEVERITIES } from '@/utils/scanView'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

const props = defineProps<Props>()

const tone = computed<string>(() => {
  if (props.scan.status === 'FAILED') {
    return 'var(--err)'
  }

  if (props.scan.status === 'CANCELLED') {
    return 'var(--fg-faint)'
  }

  return props.state.isFinished.value ? 'var(--ok)' : 'var(--fg)'
})

const severities = computed(() => MATCH_SEVERITIES.filter((severity) => props.state.counts.value[severity]))

const label = computed<string>(() => {
  if (props.scan.status === 'QUEUED') {
    return 'Waiting for a worker'
  }

  if (props.state.isLive.value) {
    return `${Math.round(props.state.percent.value)}% done`
  }

  return props.scan.status === 'COMPLETED' ? 'Completed' : props.scan.status.toLowerCase().replace(/^./, (c) => c.toUpperCase())
})
</script>

<template>
  <section v-if="!state.isFinished.value || scan.error_message || state.blockedHosts.value.length" class="p-scan-progress">
    <div v-if="!state.isFinished.value" class="p-scan-progress__top">
      <div class="p-scan-progress__overall">
        <span class="p-scan-progress__label">{{ label }}</span>
        <div class="p-scan-progress__bar" :class="{ 'is-live': state.isLive.value }">
          <span :style="{ width: `${state.percent.value}%`, background: tone }" />
        </div>
      </div>

      <div v-if="severities.length" class="p-scan-progress__counts">
        <span v-for="sev in severities" :key="sev">
          <i :style="{ background: `var(--sev-${sev})` }" />
          <b>{{ state.counts.value[sev] }}</b> {{ sev }}
        </span>
      </div>
    </div>

    <PScanStages v-if="state.stages.value.length && !state.isFinished.value" :stages="state.stages.value" />

    <p v-if="state.blockedHosts.value.length" class="p-scan-progress__note is-warn">
      Refused {{ state.blockedHosts.value.length }} out-of-scope {{ state.blockedHosts.value.length === 1 ? 'host' : 'hosts' }}:
      <code>{{ state.blockedHosts.value.join(', ') }}</code>
    </p>

    <p v-if="scan.error_message" class="p-scan-progress__note is-error">{{ scan.error_message }}</p>
  </section>
</template>

<style scoped>
.p-scan-progress {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.p-scan-progress__top {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-scan-progress__overall {
  flex: 1;
  min-width: 240px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-scan-progress__label {
  font-size: 13px;
  font-weight: 500;
  color: var(--fg);
}

.p-scan-progress__bar {
  height: 6px;
  border-radius: 999px;
  background: var(--surface-3);
  overflow: hidden;
}

.p-scan-progress__bar span {
  display: block;
  height: 100%;
  border-radius: inherit;
  transition: width var(--dur-slow) var(--ease-out);
}

.p-scan-progress__bar.is-live span {
  background-image: linear-gradient(90deg, transparent, var(--shimmer-strong), transparent) !important;
  background-size: 200% 100%;
  animation: p-scan-sheen 1.6s linear infinite;
}

.p-scan-progress__counts {
  display: flex;
  gap: 14px;
  font-size: 12px;
  color: var(--fg-subtle);
  text-transform: capitalize;
}

.p-scan-progress__counts span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.p-scan-progress__counts i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
}

.p-scan-progress__counts b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-scan-progress__note {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: 12.5px;
  line-height: 1.5;
}

.p-scan-progress__note.is-warn {
  color: var(--sev-medium);
  background: color-mix(in srgb, var(--sev-medium) 9%, transparent);
}

.p-scan-progress__note.is-error {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-scan-progress__note code {
  font-family: var(--font-mono);
  font-size: 12px;
}

@keyframes p-scan-sheen {
  from {
    background-position: 200% 0;
  }

  to {
    background-position: -200% 0;
  }
}
</style>
