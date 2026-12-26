<script setup lang="ts">
/**
 * What a scan was asked to do, one line each: where it started, what it
 * ran and the limits it kept to. Settings left at "off" are not listed.
 */

import { computed } from 'vue'
import type { ScanRecord } from '@/types'
import { coverageReasons, outcomeText, scanCoverageDetails, scanSetup } from '@/utils/scanView'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const lines = computed(() => scanSetup(props.scan))
const coverage = computed(() => scanCoverageDetails(props.scan))
const reasons = computed(() => coverageReasons(props.scan))
</script>

<template>
  <section class="p-block">
    <header class="p-block__head"><h2>Setup</h2></header>
    <dl class="p-props">
      <div v-for="line in lines" :key="line.label">
        <dt>{{ line.label }}</dt>
        <dd>{{ line.value }}</dd>
      </div>
    </dl>
  </section>
  <section v-if="scan.summary.coverage" class="p-block">
    <header class="p-block__head"><h2>Coverage</h2></header>
    <dl class="p-props">
      <div><dt>Outcome</dt><dd>{{ outcomeText(scan) }}</dd></div>
      <div v-if="reasons.length"><dt>Limitations</dt><dd>{{ reasons.join(' ') }}</dd></div>
      <div v-for="row in coverage" :key="row.label">
        <dt>{{ row.label }}</dt>
        <dd>{{ row.value }}</dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.p-props {
  --props-label: 210px;
}

@container (max-width: 560px) {
  .p-props {
    --props-label: 120px;
  }
}
</style>
