<script setup lang="ts">
/**
 * What shows that a finding is real: the linked requests of the history,
 * the matches of a signature or check (the first few until the rest are
 * asked for), what a response said where no
 * request was matched, and what the check cannot tell. Then the
 * reproduction steps and the attached files.
 */

import { computed, ref } from 'vue'
import PCodeBlock from '@/components/atoms/PCodeBlock.vue'
import PAttachedFiles from '@/components/files/PAttachedFiles.vue'
import PFindingMatch from './PFindingMatch.vue'
import PFindingRequests from './PFindingRequests.vue'
import { t, tn } from '@/i18n'
import type { EvidenceMatch, Finding } from '@/types'
import { observedEntries } from '@/utils/findingView'
import { maskText } from '@/utils/secrets'

interface Props {
  finding: Finding
}

const props = defineProps<Props>()

const FIRST = 3

const all = ref<boolean>(false)
const linked = ref<number | null>(null)
const open = ref<Set<number>>(new Set([0]))

const matches = computed<EvidenceMatch[]>(() => props.finding.evidence?.matches ?? [])
const total = computed<number>(() => props.finding.evidence?.total_matches ?? matches.value.length)
const shown = computed<EvidenceMatch[]>(() => (all.value || matches.value.length <= FIRST + 1 ? matches.value : matches.value.slice(0, FIRST)))
const observed = computed(() => (matches.value.length ? [] : observedEntries(props.finding)))
const bare = computed<boolean>(() => linked.value === 0 && !matches.value.length && !observed.value.length && !props.finding.poc)

function toggle(index: number, on: boolean): void {
  const next = new Set(open.value)

  if (on) {
    next.add(index)
  } else {
    next.delete(index)
  }

  open.value = next
}
</script>

<template>
  <div class="p-finding-evidence">
    <PFindingRequests :finding="finding" @count="(count) => (linked = count)" />

    <section v-if="matches.length || observed.length || bare || finding.evidence?.limitations">
      <h3>
        {{ t('findings.proof.title') }}
        <span v-if="total > matches.length && matches.length">{{ t('findings.proof.shown', { shown: matches.length, count: total }) }}</span>
        <span v-else-if="matches.length > 1">{{ matches.length }}</span>
      </h3>

      <div v-if="matches.length" class="p-finding-evidence__matches">
        <PFindingMatch v-for="(match, index) in shown" :key="index" :match="match" :index="index" :open="open.has(index)" @update:open="(on) => toggle(index, on ?? false)" />
        <button v-if="shown.length < matches.length" type="button" class="p-finding-evidence__more" @click="all = true">{{ tn('findings.proof.more', matches.length - shown.length) }}</button>
      </div>

      <dl v-else-if="observed.length" class="p-finding-evidence__observed">
        <div v-for="[name, value] in observed" :key="name"><dt>{{ name }}</dt><dd>{{ maskText(value) }}</dd></div>
      </dl>

      <p v-else-if="bare" class="p-finding-evidence__bare">{{ t('findings.proof.none') }}</p>

      <p v-if="finding.evidence?.limitations" class="p-finding-evidence__limits" role="note">
        <strong>{{ t('findings.proof.limits') }}:</strong> {{ finding.evidence.limitations }}
      </p>
    </section>

    <section v-if="finding.poc">
      <h3>{{ t('findings.proof.reproduction') }}</h3>
      <PCodeBlock multiline>{{ maskText(finding.poc) }}</PCodeBlock>
    </section>

    <PAttachedFiles compact kind="finding" :object-id="finding.id" />
  </div>
</template>

<style scoped>
.p-finding-evidence {
  display: flex;
  flex-direction: column;
  gap: 32px;
}

.p-finding-evidence h3 span {
  margin-left: 6px;
  font-weight: 400;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-finding-evidence__matches,
.p-finding-evidence__observed {
  overflow: hidden;
  border-radius: var(--r-4);
  background: var(--fill-1);
}

.p-finding-evidence__more {
  width: 100%;
  padding: 12px 18px 12px 42px;
  border-top: 1px solid var(--line);
  font-size: var(--t-base);
  text-align: left;
  color: var(--fg-subtle);
}

.p-finding-evidence__more:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-finding-evidence__observed {
  display: grid;
  gap: 6px;
  margin: 0;
  padding: 14px 18px;
}

.p-finding-evidence__observed > div {
  display: grid;
  grid-template-columns: 120px minmax(0, 1fr);
  gap: 12px;
}

.p-finding-evidence__observed dt {
  font-size: var(--t-base);
  line-height: 1.6;
  overflow-wrap: anywhere;
  color: var(--fg-faint);
}

.p-finding-evidence__observed dd {
  margin: 0;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.65;
  overflow-wrap: anywhere;
}

.p-finding-evidence__bare {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-finding-evidence__limits {
  margin: 12px 0 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-finding-evidence__limits strong {
  font-weight: 500;
  color: var(--fg-muted);
}
</style>
