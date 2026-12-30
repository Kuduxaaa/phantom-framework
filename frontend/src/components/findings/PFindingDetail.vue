<script setup lang="ts">
/**
 * A finding as one column to read from top to bottom: what it is and
 * where, the proof, what it means and how to fix it (side by side where
 * there is room), references and notes. What is needed less often (where
 * it came from, CVSS, CVE) and its history are closed at the end; its
 * tickets, with Create Linear issue while Linear is connected, come
 * before the notes; its status, confidence and next step stay in sight
 * under it. The inspector and the scan page both show it; the `close`
 * slot takes a button beside the badges.
 */

import { computed, ref, watch } from 'vue'
import PDisclosure from '@/components/atoms/PDisclosure.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PEditableProse from '@/components/molecules/PEditableProse.vue'
import PObjectAnnotations from '@/components/annotations/PObjectAnnotations.vue'
import PObjectNotes from '@/components/notes/PObjectNotes.vue'
import PFindingActions from './PFindingActions.vue'
import PFindingEvidence from './PFindingEvidence.vue'
import PFindingMore from './PFindingMore.vue'
import PFindingTickets from './PFindingTickets.vue'
import PFindingTimeline from './PFindingTimeline.vue'
import { useOpenObject } from '@/composables/useOpenObject'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { t } from '@/i18n'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'
import type { Finding } from '@/types'
import { findingHeading, findingReferences } from '@/utils/findingView'
import { enumLabel } from '@/utils/menus/finding'
import { maskUrl } from '@/utils/secrets'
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

    ui.notify(t('findings.read.splitDone', { status: enumLabel(finding.status) }))
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <div class="p-fdetail" :style="{ '--tone': `var(--sev-${finding.severity.toLowerCase()})` }">
    <div ref="body" :key="finding.id" class="p-fdetail__body">
      <header class="p-fdetail__head">
        <div class="p-fdetail__badges">
          <PSeverityBadge :level="finding.severity" size="lg" />
          <span v-if="finding.cvss_score" class="p-fdetail__chip">CVSS {{ finding.cvss_score }}</span>
          <span v-if="finding.cwe_id" class="p-fdetail__chip">{{ finding.cwe_id }}</span>
          <a
            v-for="standard in finding.standards ?? []"
            :key="`${standard.framework}:${standard.id}`"
            class="p-fdetail__chip"
            :href="standard.url"
            target="_blank"
            rel="noopener noreferrer"
            :title="t('findings.read.crossReference', { name: `${standard.framework} ${standard.id}`, title: standard.title })"
          >{{ standard.framework.startsWith('OWASP') ? `OWASP ${standard.id.split(':')[0]}` : `PCI ${standard.id}` }}</a>
          <time :datetime="finding.created_at.toISOString()" :title="finding.created_at.toLocaleString()">{{ t('findings.read.recorded', { ago: fmtRel(finding.created_at) }) }}</time>
        </div>
        <span v-if="$slots.close" class="p-fdetail__close"><slot name="close" /></span>

        <h2>{{ findingHeading(finding) }}</h2>
        <p class="p-fdetail__where">
          <code>{{ finding.affected_url ? maskUrl(finding.affected_url) : finding.target_identifier }}</code>
          <span v-if="finding.affected_parameter">{{ t('findings.read.input') }} <code>{{ finding.affected_parameter }}</code></span>
        </p>
      </header>

      <p v-if="finding.is_duplicate" class="p-fdetail__duplicate" role="note">
        <PIcon name="layers" :size="13" />
        <span>{{ t('findings.read.duplicate') }} <button type="button" @click="findings.inspect(finding.duplicate_of_id)">#{{ finding.duplicate_of_id ?? '?' }}</button></span>
        <button type="button" class="p-fdetail__split" :disabled="state.busy.value" @click="split">{{ t('findings.read.split') }}</button>
      </p>

      <p v-if="state.retesting.value || state.retested.value" class="p-fdetail__retest" :class="`is-${state.retested.value?.outcome ?? 'busy'}`" role="status">
        <span>{{ state.retested.value ? state.retested.value.message : t('findings.read.retesting') }}</span>
        <button v-if="state.retested.value" type="button" @click="openObject('flow', state.retested.value.flow_id)">{{ t('findings.read.openRequest') }}</button>
      </p>

      <PFindingEvidence :key="finding.id" :finding="finding" />

      <div class="p-fdetail__prose">
        <section>
          <h3><PIcon name="bug" :size="14" />{{ t('findings.read.meaning') }}</h3>
          <PEditableProse
            :key="finding.id"
            :value="finding.description"
            :empty="t('findings.read.meaningEmpty')"
            :placeholder="t('findings.read.meaningHint')"
            :label="t('findings.read.meaning')"
            :save="(value) => state.patch({ description: value }, t('findings.read.meaningSaved'))"
          />
        </section>

        <section>
          <h3 class="is-fix"><PIcon name="shield" :size="14" />{{ t('findings.read.fix') }}</h3>
          <PEditableProse
            :key="finding.id"
            :value="finding.remediation"
            :empty="t('findings.read.fixEmpty')"
            :placeholder="t('findings.read.fixHint')"
            :label="t('findings.read.fix')"
            :save="(value) => state.patch({ remediation: value }, t('findings.read.fixSaved'))"
          />
        </section>
      </div>

      <section v-if="references.length">
        <h3>{{ t('findings.read.references') }}</h3>
        <ul class="p-fdetail__refs">
          <li v-for="reference in references" :key="reference.href">
            <a :href="reference.href" target="_blank" rel="noopener noreferrer" :title="reference.label">{{ reference.href.replace(/^https:\/\//, '') }} <PIcon name="external" :size="11" /></a>
          </li>
        </ul>
      </section>

      <PFindingTickets :finding-id="finding.id" />

      <section class="p-fdetail__notes">
        <PObjectNotes compact kind="finding" :id="finding.id" :label="finding.title" />
        <div data-region="finding-annotations"><PObjectAnnotations kind="finding" :object-id="finding.id" /></div>
      </section>

      <div class="p-fdetail__folds">
        <PDisclosure v-model:open="more" :title="t('findings.read.details')" :hint="t('findings.read.detailsHint')">
          <PFindingMore :key="finding.id" :finding="finding" :state="state" />
        </PDisclosure>
        <PDisclosure v-model:open="history" :title="t('findings.read.history')">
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
  container: finding / inline-size;
  background: radial-gradient(ellipse 85% 300px at 25% 0, color-mix(in srgb, var(--tone) 11%, transparent), transparent);
}

.p-fdetail__body {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 32px;
  padding: 24px 32px 40px;
  animation: p-fdetail-in var(--dur) var(--ease-out);
}

.p-fdetail__body > * {
  flex-shrink: 0;
  width: 100%;
  max-width: 860px;
}

.p-fdetail :deep(h3) {
  margin: 0 0 10px;
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-fdetail__badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 14px;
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
  font-size: 12.5px;
  text-decoration: none;
  color: var(--fg-faint);
}

a.p-fdetail__chip:hover {
  color: var(--fg);
}

.p-fdetail__head h2 {
  margin: 16px 0 0;
  overflow-wrap: anywhere;
  font-size: 28px;
  font-weight: 500;
  letter-spacing: -0.03em;
  line-height: 1.2;
}

.p-fdetail__badges time {
  margin-left: auto;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-fdetail__where {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 18px;
  margin: 8px 0 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-fdetail__where code {
  font-family: var(--font-mono);
  font-size: 12.5px;
  overflow-wrap: anywhere;
  color: var(--fg-muted);
}

.p-fdetail__prose {
  display: grid;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-fdetail__prose > section {
  min-width: 0;
  padding: 18px 20px 20px;
}

.p-fdetail__prose > section + section {
  border-top: 1px solid var(--line);
}

.p-fdetail__prose > section > h3 {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--fg);
}

.p-fdetail__prose > section > h3 svg {
  color: var(--tone);
}

.p-fdetail__prose > section > h3.is-fix svg {
  color: var(--ok);
}

.p-fdetail__prose :deep(.p-prose p:last-of-type) {
  margin-bottom: 0;
}

.p-fdetail__prose :deep(.p-prose) {
  font-size: 14px;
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
  padding-top: 20px;
  border-top: 1px solid var(--line);
}

@keyframes p-fdetail-in {
  from {
    opacity: 0.3;
  }
}

@container finding (min-width: 660px) {
  .p-fdetail__prose {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .p-fdetail__prose > section + section {
    border-top: 0;
    border-left: 1px solid var(--line);
  }
}

@container finding (max-width: 480px) {
  .p-fdetail__body {
    gap: 28px;
    padding: 16px 16px 28px;
  }

  .p-fdetail__head h2 {
    font-size: 24px;
  }
}
</style>
