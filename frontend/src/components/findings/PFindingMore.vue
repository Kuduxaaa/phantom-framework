<script setup lang="ts">
/**
 * The less read half of a finding: who has it, where it came from, what
 * its severity rests on, the fix's deadline and tickets, and the report
 * for a platform.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PEditableProse from '@/components/molecules/PEditableProse.vue'
import PFindingAssignee from './PFindingAssignee.vue'
import PFindingCve from './PFindingCve.vue'
import PFindingCvss from './PFindingCvss.vue'
import PFindingPlatformReport from './PFindingPlatformReport.vue'
import PFindingRemediation from './PFindingRemediation.vue'
import PFindingTickets from './PFindingTickets.vue'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { useFindingsStore } from '@/stores/findings'
import type { Finding } from '@/types'
import { assigneeNames } from '@/utils/findingAssignees'
import { recordedScope, scopeRulesTitle, sourceLabel } from '@/utils/findingView'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

defineProps<Props>()

const findings = useFindingsStore()
</script>

<template>
  <div class="p-fmore">
    <dl class="p-props">
      <div>
        <dt>Assignee</dt>
        <dd>
          <PFindingAssignee
            :value="finding.assignee"
            :names="assigneeNames(findings.items)"
            :disabled="state.busy.value"
            @save="(name) => state.patch({ assignee: name }, name ? `Assigned to ${name}` : 'Unassigned')"
          />
        </dd>
      </div>
      <div>
        <dt>Source</dt>
        <dd :title="finding.app_version ? `Recorded with Phantom ${finding.app_version}` : undefined">{{ sourceLabel(finding) }}</dd>
      </div>
      <div v-if="finding.scan_id !== null">
        <dt>Scan</dt>
        <dd><button type="button" @click="state.viewScan">#{{ finding.scan_id }} <PIcon name="arrow-right" :size="10" /></button></dd>
      </div>
      <div v-if="finding.signature_id">
        <dt>Signature</dt>
        <dd>
          <button v-if="finding.signature_pk !== null" type="button" @click="state.viewSignature">{{ finding.signature_id }} <PIcon name="arrow-right" :size="10" /></button>
          <template v-else>{{ finding.signature_id }}</template>
        </dd>
      </div>
      <div v-if="recordedScope(finding)">
        <dt>Scope</dt>
        <dd :class="{ 'is-out': finding.scope_in === false }" :title="scopeRulesTitle(finding)">{{ recordedScope(finding) }}</dd>
      </div>
    </dl>

    <section>
      <h3>Why this severity</h3>
      <PEditableProse
        :value="finding.severity_rationale"
        empty="No rationale recorded."
        placeholder="The evidence and impact the severity rests on: who is affected, what an attacker gains, what limits it."
        label="Severity rationale"
        :save="(value) => state.patch({ severity_rationale: value }, 'Rationale saved')"
      />
    </section>

    <PFindingCvss :finding="finding" :busy="state.busy.value" @save="(change) => state.patch(change, 'CVSS saved')" @severity="state.setSeverity" />
    <PFindingCve v-if="finding.cve_id" :finding-id="finding.id" :cve="finding.cve_id" />
    <PFindingRemediation :finding="finding" :state="state" />
    <PFindingTickets :finding="finding" />
    <PFindingPlatformReport :finding="finding" />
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
