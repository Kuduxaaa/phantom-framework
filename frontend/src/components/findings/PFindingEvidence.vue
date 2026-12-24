<script setup lang="ts">
/**
 * Where a finding was found and what shows it: the address and input,
 * what the signature that found it cannot tell, the linked requests of
 * the history, each match of a signature (input, payload, proof and its
 * request; secrets masked, payloads marked), the reproduction steps and
 * the attached files.
 */

import { computed, ref } from 'vue'
import PCodeBlock from '@/components/atoms/PCodeBlock.vue'
import PAttachedFiles from '@/components/files/PAttachedFiles.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import PFindingRequests from './PFindingRequests.vue'
import type { EvidenceMatch, Finding } from '@/types'
import { useUiStore } from '@/stores/ui'
import { extractedEntries, matchBody, matchCurl, matchTitle } from '@/utils/findingView'
import { maskText, maskUrl } from '@/utils/secrets'

interface Props {
  finding: Finding
}

const props = defineProps<Props>()

const matches = computed<EvidenceMatch[]>(() => props.finding.evidence?.matches ?? [])
const total = computed<number>(() => props.finding.evidence?.total_matches ?? matches.value.length)
const linked = ref<number>(0)

const ui = useUiStore()

async function copyCurl(match: EvidenceMatch): Promise<void> {
  try {
    await navigator.clipboard.writeText(maskText(matchCurl(match) ?? ''))
    ui.notify('Copied cURL command')
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <div class="p-finding-evidence">
    <section v-if="finding.affected_url || finding.affected_parameter">
      <h3>Where it was found</h3>
      <dl class="p-finding-evidence__facts">
        <div v-if="finding.affected_url"><dt>Address</dt><dd>{{ maskUrl(finding.affected_url) }}</dd></div>
        <div v-if="finding.affected_parameter"><dt>Input</dt><dd>{{ finding.affected_parameter }}</dd></div>
      </dl>
    </section>

    <p v-if="!matches.length && !finding.poc && !linked" class="p-finding-evidence__muted">No matched requests or reproduction recorded. Link requests from HTTP history (right click, Link to finding…).</p>

    <PFindingRequests :finding="finding" @count="linked = $event" />

    <p v-if="finding.evidence?.limitations" class="p-finding-evidence__limits" role="note">
      <strong>What this check cannot tell:</strong> {{ finding.evidence.limitations }}
    </p>

    <section v-if="matches.length">
      <h3>
        Matched requests
        <span v-if="total > matches.length">{{ matches.length }} of {{ total }}</span>
      </h3>

      <div class="p-finding-evidence__matches">
        <article v-for="(match, index) in matches" :key="index" class="p-finding-evidence__match">
          <dl v-if="match.payload || match.reflection" class="p-finding-evidence__facts is-inset">
            <div v-if="match.payload"><dt>Payload</dt><dd>{{ maskText(match.payload) }}</dd></div>
            <div v-if="match.reflection"><dt>Proof</dt><dd>{{ maskText(match.reflection) }}</dd></div>
          </dl>

          <button v-if="matchCurl(match)" type="button" class="p-finding-evidence__curl" @click="copyCurl(match)">Copy as cURL</button>

          <div class="p-finding-evidence__message">
            <PMessageView :label="matchTitle(match, index)" :head="matchBody(match)" :marks="match.payload ? [match.payload] : []" />
          </div>

          <dl v-if="extractedEntries(match).length" class="p-finding-evidence__extract">
            <div v-for="[key, value] in extractedEntries(match)" :key="key">
              <dt>{{ key }}</dt>
              <dd>{{ maskText(value) }}</dd>
            </div>
          </dl>
        </article>
      </div>
    </section>

    <section v-if="finding.poc">
      <h3>Reproduction</h3>
      <PCodeBlock multiline>{{ maskText(finding.poc) }}</PCodeBlock>
    </section>

    <PAttachedFiles kind="finding" :object-id="finding.id" />
  </div>
</template>

<style scoped>
.p-finding-evidence {
  display: flex;
  flex-direction: column;
  gap: 22px;
}

.p-finding-evidence__facts {
  display: grid;
  gap: 6px;
  margin: 0;
  font-size: 12.5px;
}

.p-finding-evidence__facts.is-inset {
  padding: 12px 14px;
}

.p-finding-evidence__facts div {
  display: grid;
  grid-template-columns: 72px minmax(0, 1fr);
}

.p-finding-evidence__facts dt {
  color: var(--fg-faint);
}

.p-finding-evidence__facts dd {
  margin: 0;
  max-height: 120px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.55;
  overflow-wrap: anywhere;
}

.p-finding-evidence__curl {
  display: block;
  margin: 0 0 8px 14px;
  font-size: 12px;
  color: var(--fg-muted);
}

.p-finding-evidence__match > .p-finding-evidence__curl:first-child {
  margin-top: 10px;
}

.p-finding-evidence__curl:hover {
  color: var(--fg);
}

.p-finding-evidence h3 span {
  font-family: var(--font-mono);
  font-weight: 500;
  letter-spacing: 0;
  text-transform: none;
}

.p-finding-evidence__muted {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-finding-evidence__matches {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-finding-evidence__match {
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  overflow: hidden;
}

.p-finding-evidence__message {
  height: 200px;
  display: flex;
  flex-direction: column;
}

.p-finding-evidence__extract {
  display: grid;
  gap: 4px;
  margin: 0;
  padding: 10px 14px;
  box-shadow: inset 0 1px 0 var(--line-soft);
  font-family: var(--font-mono);
  font-size: 12px;
}

.p-finding-evidence__extract div {
  display: flex;
  gap: 8px;
  min-width: 0;
}

.p-finding-evidence__extract dt {
  color: var(--fg-faint);
}

.p-finding-evidence__extract dd {
  margin: 0;
  color: var(--fg);
  overflow-wrap: anywhere;
}

.p-finding-evidence__limits {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-finding-evidence__limits strong {
  color: var(--fg);
  font-weight: 500;
}
</style>
