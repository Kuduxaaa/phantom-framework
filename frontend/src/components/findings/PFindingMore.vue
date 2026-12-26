<script setup lang="ts">
/**
 * The less read half of a finding: where it came from, its CVSS and
 * what is known about its CVE.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PFindingCve from './PFindingCve.vue'
import PFindingCvss from './PFindingCvss.vue'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { t } from '@/i18n'
import type { Finding } from '@/types'
import { recordedScope, scopeRulesTitle, sourceLabel } from '@/utils/findingView'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

defineProps<Props>()
</script>

<template>
  <div class="p-fmore">
    <dl class="p-props">
      <div>
        <dt>{{ t('findings.origin.source') }}</dt>
        <dd :title="finding.app_version ? t('findings.origin.recorded', { version: finding.app_version }) : undefined">{{ sourceLabel(finding) }}</dd>
      </div>
      <div v-if="finding.scan_id !== null">
        <dt>{{ t('findings.origin.scan') }}</dt>
        <dd><button type="button" @click="state.viewScan">#{{ finding.scan_id }} <PIcon name="arrow-right" :size="10" /></button></dd>
      </div>
      <div v-if="finding.signature_id">
        <dt>{{ t('findings.origin.signature') }}</dt>
        <dd>
          <button v-if="finding.signature_pk !== null" type="button" @click="state.viewSignature">{{ finding.signature_id }} <PIcon name="arrow-right" :size="10" /></button>
          <template v-else>{{ finding.signature_id }}</template>
        </dd>
      </div>
      <div v-if="recordedScope(finding)">
        <dt>{{ t('findings.origin.scope') }}</dt>
        <dd :class="{ 'is-out': finding.scope_in === false }" :title="scopeRulesTitle(finding)">{{ recordedScope(finding) }}</dd>
      </div>
    </dl>

    <PFindingCvss :finding="finding" :busy="state.busy.value" @save="(change) => state.patch(change, t('findings.read.cvssSaved'))" />
    <PFindingCve v-if="finding.cve_id" :finding-id="finding.id" :cve="finding.cve_id" />
  </div>
</template>

<style scoped>
.p-fmore {
  display: flex;
  flex-direction: column;
  gap: 24px;
}

.p-fmore .is-out {
  color: var(--err);
}
</style>
