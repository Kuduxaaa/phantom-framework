<script setup lang="ts">
/**
 * Overview of a signature: its description, tags and references, then
 * each request it sends and what it checks the response for, read from
 * the YAML source. When the source cannot be read, it says so and points
 * to the Source tab.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PSignatureRequest from './PSignatureRequest.vue'
import type { SignatureTemplate } from '@/types'
import type { SignatureSummary } from '@/utils/signatureSummary'

interface Props {
  template: SignatureTemplate
  summary:  SignatureSummary | null
  loading:  boolean
}

defineProps<Props>()

const emit = defineEmits<{ source: [] }>()

function host(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '')
  } catch {
    return url
  }
}
</script>

<template>
  <div class="p-sig-overview">
    <div v-if="loading && !summary" class="p-sig-overview__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <template v-else>
      <section class="p-sig-overview__card">
        <h2>About</h2>
        <p class="p-sig-overview__description">{{ summary?.description ?? template.description ?? 'No description.' }}</p>

        <ul v-if="(summary?.tags ?? template.tags).length" class="p-sig-overview__tags">
          <li v-for="tag in summary?.tags ?? template.tags" :key="tag">{{ tag }}</li>
        </ul>

        <ul v-if="summary?.references.length" class="p-sig-overview__refs">
          <li v-for="reference in summary.references" :key="reference">
            <a :href="reference" target="_blank" rel="noopener noreferrer">
              <PIcon name="external" :size="11" />
              {{ host(reference) }}
            </a>
          </li>
        </ul>
      </section>

      <section v-if="summary?.requests.length" class="p-sig-overview__card">
        <h2>
          What it sends and looks for
          <span v-if="summary.stopAtFirstMatch">Stops at the first match</span>
        </h2>

        <div class="p-sig-overview__requests">
          <PSignatureRequest
            v-for="(request, index) in summary.requests"
            :key="index"
            :request="request"
            :index="index"
            :total="summary.requests.length"
          />
        </div>
      </section>

      <p v-else-if="!summary" class="p-sig-overview__unread">
        This source could not be summarised.
        <button type="button" @click="emit('source')">Open the source</button>
      </p>
    </template>
  </div>
</template>

<style scoped>
.p-sig-overview {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.p-sig-overview__loading {
  display: grid;
  gap: 16px;
}

.p-sig-overview__loading span {
  height: 160px;
  border-radius: var(--r-4);
}

.p-sig-overview__card {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 4px 0 28px;
}

.p-sig-overview__card + .p-sig-overview__card {
  padding-top: 24px;
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-sig-overview__card h2 {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin: 0;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-sig-overview__card h2 span {
  font-size: var(--t-sm);
  font-weight: 500;
  letter-spacing: 0;
  text-transform: none;
  color: var(--fg-subtle);
}

.p-sig-overview__description {
  margin: 0;
  max-width: 72ch;
  font-size: var(--t-base);
  line-height: 1.65;
  color: var(--fg-muted);
}

.p-sig-overview__tags,
.p-sig-overview__refs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-sig-overview__tags li {
  height: 24px;
  padding: 0 9px;
  display: inline-flex;
  align-items: center;
  border-radius: var(--r-2);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  background: var(--fill-1);
}

.p-sig-overview__refs a {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease);
}

.p-sig-overview__refs a:hover {
  color: var(--fg);
}

.p-sig-overview__requests {
  display: flex;
  flex-direction: column;
  gap: 24px;
}

.p-sig-overview__requests > * + * {
  padding-top: 24px;
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-sig-overview__unread {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-sig-overview__unread button {
  margin-left: 6px;
  font-weight: 500;
  color: var(--fg-muted);
}
</style>
