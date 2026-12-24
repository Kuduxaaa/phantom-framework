<script setup lang="ts">
/**
 * Evidence of a finding: what the signature that found it cannot tell,
 * the requests of the history linked to it, each
 * matched request in the shared message viewer (secrets masked, payloads
 * marked), extracted values, the reproduction steps, and the vault files
 * attached as evidence.
 */

import { computed, ref } from 'vue'
import PCodeBlock from '@/components/atoms/PCodeBlock.vue'
import PAttachedFiles from '@/components/files/PAttachedFiles.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import PFindingRequests from './PFindingRequests.vue'
import type { EvidenceMatch, Finding } from '@/types'
import { extractedEntries, matchBody, matchTitle } from '@/utils/findingView'
import { maskText } from '@/utils/secrets'

interface Props {
  finding: Finding
}

const props = defineProps<Props>()

const matches = computed<EvidenceMatch[]>(() => props.finding.evidence?.matches ?? [])
const total = computed<number>(() => props.finding.evidence?.total_matches ?? matches.value.length)
const linked = ref<number>(0)
</script>

<template>
  <div class="p-finding-evidence">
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
          <div class="p-finding-evidence__message">
            <PMessageView :label="matchTitle(match, index)" :head="matchBody(match)" :marks="match.payload ? [match.payload] : []" />
          </div>

          <div v-if="match.reflection" class="p-finding-evidence__reflection">
            <span class="p-finding-evidence__reflection-label">Reflected in response</span>
            <PCodeBlock multiline>{{ match.reflection }}</PCodeBlock>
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

.p-finding-evidence h3 {
  display: flex;
  align-items: baseline;
  gap: 8px;
  margin: 0 0 10px;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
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

.p-finding-evidence__reflection {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 14px;
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-finding-evidence__reflection-label {
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.02em;
  text-transform: uppercase;
  color: var(--fg-faint);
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
