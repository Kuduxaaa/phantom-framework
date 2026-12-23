<script setup lang="ts">
/**
 * How to fix a finding: the remediation deadline and risk acceptance
 * (`PFindingRemediation`), the remediation text (editable in place) and
 * links derived from its CWE and CVE identifiers.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PEditableProse from '@/components/molecules/PEditableProse.vue'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import type { Finding } from '@/types'
import { findingReferences } from '@/utils/findingView'
import PFindingRemediation from './PFindingRemediation.vue'
import PFindingTickets from './PFindingTickets.vue'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

const props = defineProps<Props>()

const references = computed(() => findingReferences(props.finding))
</script>

<template>
  <div class="p-finding-fix">
    <PFindingRemediation :finding="finding" :state="state" />

    <PFindingTickets :finding="finding" />

    <section>
      <h3>Suggested fix</h3>
      <PEditableProse
        :value="finding.remediation"
        empty="No remediation recorded."
        placeholder="How should the team fix this? Specific, testable steps."
        label="Remediation"
        :save="(value) => state.patch({ remediation: value }, 'Remediation saved')"
      />
    </section>

    <section v-if="references.length">
      <h3>References</h3>
      <a v-for="reference in references" :key="reference.href" :href="reference.href" target="_blank" rel="noopener noreferrer" class="p-finding-fix__ref">
        <PIcon name="external" :size="11" />
        <span>{{ reference.label }}</span>
        <span class="p-finding-fix__url">{{ reference.href.replace(/^https:\/\//, '') }}</span>
      </a>
    </section>
  </div>
</template>

<style scoped>
.p-finding-fix {
  display: flex;
  flex-direction: column;
  gap: 22px;
}

.p-finding-fix h3 {
  margin: 0 0 8px;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}



.p-finding-fix__ref {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 32px;
  margin: 0 -8px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-finding-fix__ref:hover {
  background: var(--hover);
}

.p-finding-fix__url {
  min-width: 0;
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 400;
  color: var(--fg-faint);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
</style>
