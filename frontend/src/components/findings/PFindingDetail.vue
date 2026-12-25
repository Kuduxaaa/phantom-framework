<script setup lang="ts">
/**
 * A finding as one column to read from top to bottom: what it is and how
 * it is triaged, what it means, how to fix it, where it was found with
 * the requests that show it, references and notes. What is needed less
 * often (where it came from, CVSS, CVE) and
 * its history are closed at the end. The inspector and the scan page
 * both show it; the `close` slot takes a button beside the badges.
 */

import { computed, ref, watch } from 'vue'
import PDisclosure from '@/components/atoms/PDisclosure.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PEditableProse from '@/components/molecules/PEditableProse.vue'
import PObjectAnnotations from '@/components/annotations/PObjectAnnotations.vue'
import PObjectNotes from '@/components/notes/PObjectNotes.vue'
import PFindingActions from './PFindingActions.vue'
import PFindingEvidence from './PFindingEvidence.vue'
import PFindingMore from './PFindingMore.vue'
import PFindingTimeline from './PFindingTimeline.vue'
import { useOpenObject } from '@/composables/useOpenObject'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'
import type { Finding } from '@/types'
import { CONFIDENCE_OPTIONS, STATUS_OPTIONS, findingReferences } from '@/utils/findingView'
import { fmtRel } from '@/utils/time'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

const props = defineProps<Props>()

const findings = useFindingsStore()
const ui = useUiStore()
const openObject = useOpenObject()

const body = ref<HTMLElement | null>(null)
const more = ref<boolean>(false)
const history = ref<boolean>(false)

const references = computed(() => findingReferences(props.finding))

watch(() => props.finding.id, () => {
  more.value = false
  history.value = false
  body.value?.scrollTo({ top: 0 })
})

async function split(): Promise<void> {
  try {
    const finding = await findings.split(props.finding.id)

    ui.notify(`Split out; status back to ${finding.status.toLowerCase().replace(/_/g, ' ')}`)
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <div class="p-fdetail">
    <div ref="body" class="p-fdetail__body">
      <header class="p-fdetail__head">
        <div class="p-fdetail__badges">
          <PSeverityBadge :level="finding.severity" />
          <span v-if="finding.cvss_score" class="p-fdetail__chip">CVSS {{ finding.cvss_score }}</span>
          <span v-if="finding.cwe_id" class="p-fdetail__chip">{{ finding.cwe_id }}</span>
          <a
            v-for="standard in finding.standards ?? []"
            :key="`${standard.framework}:${standard.id}`"
            class="p-fdetail__chip"
            :href="standard.url"
            target="_blank"
            rel="noopener noreferrer"
            :title="`${standard.framework} ${standard.id}: ${standard.title} (a cross-reference, not a compliance statement)`"
          >{{ standard.framework.startsWith('OWASP') ? `OWASP ${standard.id.split(':')[0]}` : `PCI ${standard.id}` }}</a>
        </div>
        <span v-if="$slots.close" class="p-fdetail__close"><slot name="close" /></span>

        <h2>{{ finding.title }}</h2>
        <p>{{ [finding.target_identifier, `recorded ${fmtRel(finding.created_at)}`].filter(Boolean).join(' · ') }}</p>
      </header>

      <p v-if="finding.is_duplicate" class="p-fdetail__duplicate" role="note">
        <PIcon name="layers" :size="13" />
        <span>Duplicate of finding <button type="button" @click="findings.inspect(finding.duplicate_of_id)">#{{ finding.duplicate_of_id ?? '?' }}</button></span>
        <button type="button" class="p-fdetail__split" :disabled="state.busy.value" @click="split">Split out</button>
      </p>

      <section class="p-fdetail__triage" aria-label="Triage">
        <label>
          <span>Status</span>
          <PSelect :model-value="finding.status" :options="STATUS_OPTIONS" :disabled="state.busy.value" size="sm" @update:model-value="state.setStatus" />
        </label>
        <label>
          <span>Confidence</span>
          <PSelect :model-value="finding.confidence" :options="CONFIDENCE_OPTIONS" :disabled="state.busy.value" size="sm" @update:model-value="(value) => state.patch({ confidence: value as Finding['confidence'] }, `Confidence: ${value}`)" />
        </label>
      </section>

      <p v-if="state.retesting.value || state.retested.value" class="p-fdetail__retest" :class="`is-${state.retested.value?.outcome ?? 'busy'}`" role="status">
        <span>{{ state.retested.value ? state.retested.value.message : 'Sending its request again…' }}</span>
        <button v-if="state.retested.value" type="button" @click="openObject('flow', state.retested.value.flow_id)">Open request</button>
      </p>

      <section>
        <h3>What it means</h3>
        <PEditableProse
          :key="finding.id"
          :value="finding.description"
          empty="No description recorded."
          placeholder="What is the issue, where, and what can an attacker do with it?"
          label="Description"
          :save="(value) => state.patch({ description: value }, 'Description saved')"
        />
      </section>

      <section>
        <h3>How to fix it</h3>
        <PEditableProse
          :key="finding.id"
          :value="finding.remediation"
          empty="No fix recorded."
          placeholder="How should the team fix this? Specific, testable steps."
          label="Remediation"
          :save="(value) => state.patch({ remediation: value }, 'Remediation saved')"
        />
      </section>

      <PFindingEvidence :key="finding.id" :finding="finding" />

      <section v-if="references.length">
        <h3>References</h3>
        <ul class="p-fdetail__refs">
          <li v-for="reference in references" :key="reference.href">
            <a :href="reference.href" target="_blank" rel="noopener noreferrer" :title="reference.label">{{ reference.href.replace(/^https:\/\//, '') }} <PIcon name="external" :size="11" /></a>
          </li>
        </ul>
      </section>

      <section class="p-fdetail__notes">
        <PObjectNotes compact kind="finding" :id="finding.id" :label="finding.title" />
        <div data-region="finding-annotations"><PObjectAnnotations kind="finding" :object-id="finding.id" /></div>
      </section>

      <div class="p-fdetail__folds">
        <PDisclosure v-model:open="more" title="Details" hint="Source and CVSS">
          <PFindingMore :key="finding.id" :finding="finding" :state="state" />
        </PDisclosure>
        <PDisclosure v-model:open="history" title="History">
          <PFindingTimeline :finding="finding" />
        </PDisclosure>
      </div>
    </div>

    <PFindingActions :finding="finding" :state="state" />
  </div>
</template>

<style scoped>
.p-fdetail {
  flex: 1;
  min-height: 0;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.p-fdetail__body {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 28px;
  padding: 18px 24px 28px;
}

.p-fdetail__body > * {
  flex-shrink: 0;
}

.p-fdetail :deep(h3) {
  margin: 0 0 8px;
  font-size: 13.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-fdetail__badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-height: 28px;
}

.p-fdetail__close {
  position: absolute;
  top: 0;
  right: 0;
}

.p-fdetail__head {
  position: relative;
}

.p-fdetail__head:has(.p-fdetail__close) .p-fdetail__badges {
  padding-right: 40px;
}

.p-fdetail__chip {
  padding: 2px 7px;
  border-radius: var(--r-2);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 12px;
  text-decoration: none;
  color: var(--fg-muted);
}

a.p-fdetail__chip:hover {
  color: var(--fg);
}

.p-fdetail__head h2 {
  margin: 10px 0 0;
  overflow-wrap: anywhere;
  font-size: 19px;
  font-weight: 500;
  letter-spacing: -0.015em;
  line-height: 1.3;
}

.p-fdetail__head p {
  margin: 6px 0 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-fdetail__triage {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.p-fdetail__triage label {
  display: grid;
  gap: 6px;
  font-size: 12px;
  color: var(--fg-subtle);
}

.p-fdetail__duplicate {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-fdetail__duplicate > span {
  flex: 1;
}

.p-fdetail__duplicate button {
  color: var(--fg);
}

.p-fdetail__retest {
  display: flex;
  align-items: baseline;
  gap: 12px;
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: 13px;
  line-height: 1.45;
  color: var(--fg-muted);
}

.p-fdetail__retest.is-same,
.p-fdetail__retest.is-failed {
  color: var(--fg);
}

.p-fdetail__retest > span {
  flex: 1;
  overflow-wrap: anywhere;
}

.p-fdetail__retest button {
  flex-shrink: 0;
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 3px;
}

.p-fdetail__split {
  padding: 2px 8px;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-fdetail__refs {
  display: grid;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: 13px;
}

.p-fdetail__refs a {
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-fdetail__refs a:hover {
  color: var(--fg);
}

.p-fdetail__notes {
  display: grid;
  gap: 12px;
}

.p-fdetail__folds {
  display: grid;
  gap: 4px;
  padding-top: 16px;
  border-top: 1px solid var(--line-soft);
}
</style>
