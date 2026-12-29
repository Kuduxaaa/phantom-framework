<script setup lang="ts">
/**
 * Published data about the CVE a finding names: NVD's CVSS (v4.0 and
 * v3.1), the EPSS probability of exploitation and whether CISA lists it
 * as exploited. It describes the CVE, not this finding: it sits beside
 * the finding's own score and never replaces it. Read once a day;
 * Refresh reads it again.
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { findingsApi } from '@/api/resources'
import type { CveData } from '@/api/types'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { fmtRel } from '@/utils/time'

const props = defineProps<{ findingId: number; cve: string }>()

const ui = useUiStore()
const workspace = useWorkspaceStore()

const data = ref<CveData | null>(null)
const loading = ref<boolean>(false)

async function load(refresh = false): Promise<void> {
  if (!workspace.ready) return

  loading.value = true

  try {
    data.value = await findingsApi.cve(props.findingId, refresh)
  } catch (failure) {
    ui.fail(failure)
  } finally {
    loading.value = false
  }
}

watch(() => [props.findingId, props.cve], () => void load(), { immediate: true })

function percent(value: number): string {
  return `${(value * 100).toFixed(value < 0.01 ? 2 : 1)}%`
}
</script>

<template>
  <section class="p-cve" :aria-busy="loading">
    <header>
      <h3>{{ cve }}</h3>
      <small>Published data about this CVE; your score above stays your own.</small>
      <PButton size="sm" variant="ghost" :disabled="loading" @click="load(true)">Refresh</PButton>
    </header>

    <dl v-if="data" class="p-cve__facts">
      <div v-if="data.nvd?.cvss_v40"><dt>CVSS 4.0 (NVD)</dt><dd><b>{{ data.nvd.cvss_v40.score }}</b> <code>{{ data.nvd.cvss_v40.vector }}</code></dd></div>
      <div v-if="data.nvd?.cvss_v31"><dt>CVSS 3.x (NVD)</dt><dd><b>{{ data.nvd.cvss_v31.score }}</b> <code>{{ data.nvd.cvss_v31.vector }}</code></dd></div>
      <div v-if="data.nvd && !data.nvd.cvss_v31 && !data.nvd.cvss_v40"><dt>CVSS (NVD)</dt><dd>Not scored yet ({{ data.nvd.status ?? 'unknown status' }})</dd></div>
      <div v-if="data.epss"><dt>EPSS</dt><dd><b>{{ percent(data.epss.score) }}</b> chance of exploitation in 30 days · higher than {{ percent(data.epss.percentile) }} of CVEs</dd></div>
      <div><dt>CISA KEV</dt><dd v-if="data.kev" class="is-kev">Known exploited since {{ data.kev.date_added }}<template v-if="data.kev.ransomware === 'Known'"> · used in ransomware</template></dd><dd v-else>Not listed</dd></div>
    </dl>

    <p v-if="data?.errors" class="p-cve__errors">Not read: {{ Object.keys(data.errors).join(', ') }}. Refresh to try again.</p>
    <p v-if="data?.fetched_at" class="p-cve__time">Read {{ fmtRel(new Date(data.fetched_at)) }}</p>
  </section>
</template>

<style scoped>
.p-cve {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-cve header {
  display: flex;
  align-items: baseline;
  gap: 10px;
}

.p-cve h3 {
  margin: 0;
  font: 600 var(--t-base) var(--font-mono);
}

.p-cve header small {
  flex: 1;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-cve__facts {
  display: grid;
  gap: 6px;
  margin: 0;
  font-size: var(--t-base);
}

.p-cve__facts div {
  display: grid;
  grid-template-columns: 120px 1fr;
  gap: 10px;
}

.p-cve__facts dt {
  color: var(--fg-faint);
}

.p-cve__facts dd {
  margin: 0;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-cve__facts b {
  color: var(--fg);
}

.p-cve__facts code {
  font-size: var(--t-xs);
}

.p-cve__facts .is-kev {
  color: var(--err);
}

.p-cve__errors,
.p-cve__time {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
