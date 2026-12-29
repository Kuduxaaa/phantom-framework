<script setup lang="ts">
/**
 * One request of a signature, read aloud: method and paths, headers and
 * body, how payloads are inserted, and what the response is checked for.
 */

import { ref } from 'vue'
import PSignatureChecks from './PSignatureChecks.vue'
import type { RequestSummary } from '@/utils/signatureSummary'

interface Props {
  request: RequestSummary
  index:   number
  total:   number
}

defineProps<Props>()

const PATHS = 5

const allPaths = ref<boolean>(false)

/**
 * How a payload set is referenced in the template, e.g. `{{payload}}`.
 */
function marker(name: string): string {
  return `{{${name}}}`
}

const ATTACKS: Record<string, string> = {
  batteringram: 'Battering ram: the same payload in every position',
  pitchfork:    'Pitchfork: payload lists used in step',
  clusterbomb:  'Cluster bomb: every combination of payloads',
}
</script>

<template>
  <article class="p-sig-request">
    <header>
      <span class="p-sig-request__method">{{ request.method }}</span>
      <span v-if="total > 1" class="p-sig-request__index">Request {{ index + 1 }} of {{ total }}</span>
      <span v-if="request.raw" class="p-sig-request__tag">raw</span>
      <span v-if="request.redirects" class="p-sig-request__tag">follows redirects</span>
    </header>

    <ul class="p-sig-request__paths">
      <li v-for="path in allPaths ? request.paths : request.paths.slice(0, PATHS)" :key="path"><code>{{ path }}</code></li>
    </ul>
    <button v-if="request.paths.length > PATHS" type="button" class="p-sig-request__more" @click="allPaths = !allPaths">
      {{ allPaths ? 'Show fewer paths' : `${request.paths.length - PATHS} more ${request.paths.length - PATHS === 1 ? 'path' : 'paths'}` }}
    </button>

    <dl v-if="request.headers.length || request.body" class="p-sig-request__sends">
      <div v-for="[name, value] in request.headers" :key="name">
        <dt>{{ name }}</dt>
        <dd><code>{{ value }}</code></dd>
      </div>
      <div v-if="request.body">
        <dt>Body</dt>
        <dd><code>{{ request.body }}</code></dd>
      </div>
    </dl>

    <div v-if="request.payloads.length" class="p-sig-request__payloads">
      <p>{{ ATTACKS[request.attack ?? ''] ?? (request.attack ? `Attack: ${request.attack}` : 'Payloads') }}</p>
      <div v-for="set in request.payloads" :key="set.name" class="p-sig-request__set">
        <b>{{ marker(set.name) }}</b>
        <span>{{ set.count }} {{ set.count === 1 ? 'value' : 'values' }}</span>
        <code v-for="(value, valueIndex) in set.first" :key="valueIndex">{{ value }}</code>
      </div>
    </div>

    <PSignatureChecks :matchers="request.matchers" :extractors="request.extractors" :condition="request.matchersCondition" />
  </article>
</template>

<style scoped>
.p-sig-request {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.p-sig-request header {
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-sig-request__method {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-sig-request__index,
.p-sig-request__tag {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-sig-request__tag {
  padding: 1px 7px;
  border-radius: var(--r-1);
  background: var(--surface-3);
}

.p-sig-request__paths {
  display: grid;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-sig-request code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-sig-request__more {
  align-self: flex-start;
  margin-top: -8px;
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-sig-request__sends {
  display: grid;
  gap: 4px;
  margin: 0;
}

.p-sig-request__sends div {
  display: grid;
  grid-template-columns: 140px minmax(0, 1fr);
  gap: 12px;
  font-size: var(--t-sm);
}

.p-sig-request__sends dt {
  font-family: var(--font-mono);
  color: var(--fg-faint);
}

.p-sig-request__sends dd {
  margin: 0;
}

.p-sig-request__payloads p {
  margin: 0 0 8px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-sig-request__set {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 8px;
}

.p-sig-request__set b {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
}

.p-sig-request__set span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sig-request__set code {
  padding: 1px 6px;
  border-radius: var(--r-1);
  background: var(--surface-3);
}

@media (max-width: 639.98px) {
  .p-sig-request__sends div {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
