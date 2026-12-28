<script setup lang="ts">
/**
 * The live finding inside its report section, as plain document text:
 * severity, status, confidence, CVSS as stored, CWE / CVE and asset,
 * description, steps to reproduce, remediation, the evidence requests
 * (each opens in History) and the scanner matches that ship as proof,
 * as many as the report holds, secrets masked. It is read
 * from the finding on every view, so it is edited there. A tentative
 * finding carries a tag of its own, next to severity and status;
 * rejected and unconfirmed findings are called out, a deleted one is
 * shown missing.
 */

import { computed } from 'vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PStatusPill from '@/components/atoms/PStatusPill.vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import type { Report, ReportSection } from '@/api/reportTypes'
import { useEvidenceRequests } from '@/composables/useEvidenceRequests'
import { useOpenObject } from '@/composables/useOpenObject'
import { useFindingsStore } from '@/stores/findings'
import type { EvidenceMatch, FindingStatus } from '@/types'
import { parseMarkdown } from '@/utils/notes/markdown'
import { confidenceLabel } from '@/utils/findingView'
import { findingReview, stepsMarkdown } from '@/utils/reports/finding'
import { maskText, maskUrl } from '@/utils/secrets'

const MAX_MATCHES = 20

interface Props {
  report:  Report
  section: ReportSection
}

const props = defineProps<Props>()

const findings = useFindingsStore()
const openObject = useOpenObject()

const live = computed(() => props.section.finding)
const full = computed(() => findings.items.find((finding) => finding.id === props.section.finding_id) ?? null)
const review = computed(() => findingReview(live.value?.status ?? 'new'))
const status = computed<FindingStatus>(() => (live.value?.status ?? 'new').toUpperCase() as FindingStatus)
const evidenceIds = computed<number[]>(() => props.section.evidence_flow_ids)
const evidence = useEvidenceRequests(evidenceIds)

const description = computed(() => parseMarkdown(full.value?.description ?? ''))
const steps = computed(() => parseMarkdown(full.value?.poc ? stepsMarkdown(full.value.poc) : ''))
const remediation = computed(() => parseMarkdown(full.value?.remediation ?? ''))
const matches = computed<EvidenceMatch[]>(() => (full.value?.evidence?.matches ?? []).slice(0, MAX_MATCHES))
const noLinks = new Map()
</script>

<template>
  <section v-if="live && !live.exists" class="p-fcard is-missing" aria-label="Finding">
    <p><strong>This finding was deleted.</strong> The section keeps its own text; remove it or exclude it from the report.</p>
  </section>

  <section v-else-if="live" class="p-fcard" :class="`is-${review}`" aria-label="Finding, read live">
    <header class="p-fcard__head">
      <PSeverityBadge :level="live.severity as 'info'" size="lg" />
      <PStatusPill :status="status" />
      <span v-if="live.confidence === 'tentative'" class="p-fcard__tag is-tentative">{{ confidenceLabel('tentative') }}</span>
      <span v-if="live.cvss_score" class="p-fcard__tag">CVSS {{ live.cvss_score }}</span>
      <span v-if="full?.cwe_id" class="p-fcard__tag">{{ full.cwe_id }}</span>
      <span v-if="full?.cve_id" class="p-fcard__tag">{{ full.cve_id }}</span>

      <button type="button" class="p-fcard__open" @click="openObject('finding', live.id)">Open finding</button>
    </header>

    <p v-if="review === 'rejected'" class="p-fcard__flag" role="note">
      Marked {{ live.status.replace('_', ' ') }}. Export and finalising are blocked while it is included; exclude the section or change the finding's status.
    </p>

    <p v-if="full?.affected_url" class="p-fcard__asset">
      <span>Asset</span>
      <code>{{ full.affected_url }}</code>
      <code v-if="full.affected_parameter">{{ full.affected_parameter }}</code>
    </p>

    <div v-if="description.length" class="p-fcard__field">
      <h4>Description</h4>
      <PNoteMarkdown :blocks="description" :reveal="false" :links="noLinks" readonly />
    </div>

    <div v-if="steps.length" class="p-fcard__field">
      <h4>Steps to reproduce</h4>
      <PNoteMarkdown :blocks="steps" :reveal="false" :links="noLinks" readonly />
    </div>

    <div v-if="remediation.length" class="p-fcard__field">
      <h4>Remediation</h4>
      <PNoteMarkdown :blocks="remediation" :reveal="false" :links="noLinks" readonly />
    </div>

    <div v-if="section.evidence_flow_ids.length" class="p-fcard__evidence">
      <h4>Requests</h4>
      <ul>
        <li v-for="item in evidence.items.value" :key="item.id" :class="{ 'is-gone': !item.exists }">
          <template v-if="item.flow">
            <span class="p-fcard__method">{{ item.flow.method }}</span>
            <span class="p-fcard__url">{{ item.flow.host }}{{ item.flow.path }}</span>
            <span class="p-fcard__code">{{ item.flow.status_code ?? '—' }}</span>
          </template>
          <span v-else class="p-fcard__url">Request {{ item.id }}{{ item.exists ? '' : ' (deleted)' }}</span>
          <button v-if="item.exists" type="button" @click="openObject('flow', item.id)">Open</button>
        </li>
      </ul>
    </div>

    <div v-if="matches.length" class="p-fcard__matches">
      <h4>Scanner matches</h4>
      <ul>
        <li v-for="(match, index) in matches" :key="index">
          <p class="p-fcard__matchreq">
            <span class="p-fcard__method">{{ match.method ?? 'GET' }}</span>
            <span class="p-fcard__url">{{ maskUrl(match.url ?? '') }}</span>
            <span v-if="match.status_code !== null" class="p-fcard__code">{{ match.status_code }}</span>
          </p>
          <p v-if="match.payload || match.reflection" class="p-fcard__proof">
            <template v-if="match.payload">sent <code>{{ maskText(match.payload) }}</code></template>
            <template v-if="match.payload && match.reflection"> · </template>
            <template v-if="match.reflection">matched <code>{{ maskText(match.reflection) }}</code></template>
          </p>
        </li>
      </ul>
    </div>
  </section>
</template>

<style scoped src="./finding-card.css"></style>
