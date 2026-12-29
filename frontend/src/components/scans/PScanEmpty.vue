<script setup lang="ts">
/**
 * The findings of a scan that has none: whether that says something about
 * the site, with what it left out, or what it did when it left out nothing.
 */

import { computed } from 'vue'
import { t } from '@/i18n'
import type { ScanRecord } from '@/types'
import type { ScanGap } from '@/utils/scanCoverage'
import type { ScanStage } from '@/utils/scanStages'
import { nothingFound } from '@/utils/scanView'
import PScanGaps from './PScanGaps.vue'

interface Props {
  scan:    ScanRecord
  gaps:    ScanGap[]
  stages:  ScanStage[]
  working: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ activity: [] }>()

const done = computed(() => (props.working ? [] : props.stages.filter((stage) => stage.state === 'done')))
</script>

<template>
  <section class="p-scan-empty">
    <h2>{{ t(working ? 'coverage.nothing.soon' : 'coverage.nothing.title') }}</h2>
    <p>{{ nothingFound(scan) }}</p>
    <PScanGaps v-if="gaps.length" class="p-scan-empty__gaps" :scan="scan" :gaps="gaps" @activity="emit('activity')" />
    <dl v-else-if="done.length" class="p-props">
      <div v-for="stage in done" :key="stage.name">
        <dt>{{ stage.title }}</dt>
        <dd>{{ stage.text }}</dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.p-scan-empty {
  --props-label: 150px;

  max-width: 560px;
  margin: clamp(8px, 6vh, 64px) auto 0;
}

.p-scan-empty h2 {
  margin: 0;
  font-size: var(--t-3xl);
  font-weight: 500;
  letter-spacing: -0.025em;
}

.p-scan-empty > p {
  margin: 6px 0 24px;
  font-size: var(--t-md);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-scan-empty__gaps {
  padding: 18px 20px 20px;
  border-radius: var(--r-4);
  background: var(--fill-1);
}
</style>
