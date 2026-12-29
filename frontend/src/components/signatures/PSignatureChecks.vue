<script setup lang="ts">
/**
 * What a request looks for: its matchers (type, message part, values,
 * negation and condition) and extractors (name, type, part, group). Long
 * value lists are clipped with a count, expandable in place.
 */

import { ref } from 'vue'
import type { ExtractorSummary, MatcherSummary } from '@/utils/signatureSummary'

interface Props {
  matchers:   MatcherSummary[]
  extractors: ExtractorSummary[]
  condition:  string
}

defineProps<Props>()

const CLIP = 4

const open = ref<Set<string>>(new Set())

function toggle(key: string): void {
  const next = new Set(open.value)

  if (next.has(key)) {
    next.delete(key)
  } else {
    next.add(key)
  }

  open.value = next
}

function shown(values: string[], key: string): string[] {
  return open.value.has(key) ? values : values.slice(0, CLIP)
}
</script>

<template>
  <div class="p-sig-checks">
    <div class="p-sig-checks__head">
      <span>Matchers</span>
      <span v-if="matchers.length > 1" class="p-sig-checks__cond">{{ condition === 'and' ? 'All must match' : 'Any can match' }}</span>
    </div>

    <ul>
      <li v-for="(matcher, index) in matchers" :key="`m${index}`">
        <div class="p-sig-checks__meta">
          <b>{{ matcher.type }}</b>
          <span v-if="matcher.part">in {{ matcher.part }}</span>
          <span v-if="matcher.negative" class="p-sig-checks__neg">must not match</span>
          <span v-if="matcher.values.length > 1 && matcher.condition">{{ matcher.condition === 'and' ? 'all of' : 'any of' }}</span>
        </div>
        <code v-for="(value, valueIndex) in shown(matcher.values, `m${index}`)" :key="valueIndex">{{ value }}</code>
        <button v-if="matcher.values.length > CLIP" type="button" @click="toggle(`m${index}`)">
          {{ open.has(`m${index}`) ? 'Show less' : `${matcher.values.length - CLIP} more` }}
        </button>
      </li>
    </ul>

    <template v-if="extractors.length">
      <div class="p-sig-checks__head"><span>Extractors</span></div>
      <ul>
        <li v-for="(extractor, index) in extractors" :key="`e${index}`">
          <div class="p-sig-checks__meta">
            <b>{{ extractor.name ?? extractor.type }}</b>
            <span>{{ extractor.type }} in {{ extractor.part }}</span>
            <span v-if="extractor.group !== null">group {{ extractor.group }}</span>
          </div>
          <code v-for="(value, valueIndex) in shown(extractor.values, `e${index}`)" :key="valueIndex">{{ value }}</code>
          <button v-if="extractor.values.length > CLIP" type="button" @click="toggle(`e${index}`)">
            {{ open.has(`e${index}`) ? 'Show less' : `${extractor.values.length - CLIP} more` }}
          </button>
        </li>
      </ul>
    </template>
  </div>
</template>

<style scoped>
.p-sig-checks {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-sig-checks__head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-sig-checks__cond {
  font-weight: 500;
  letter-spacing: 0;
  text-transform: none;
  color: var(--fg-subtle);
}

.p-sig-checks ul {
  display: grid;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-sig-checks li {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-sig-checks__meta {
  display: flex;
  gap: 10px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-sig-checks__meta b {
  font-weight: 500;
  color: var(--fg);
}

.p-sig-checks__neg {
  color: var(--warn);
}

.p-sig-checks code {
  max-width: 100%;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-sig-checks li button {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-sig-checks li button:hover {
  color: var(--fg);
}
</style>
