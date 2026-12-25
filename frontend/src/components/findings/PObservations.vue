<script setup lang="ts">
/**
 * What the recorded traffic already shows, under the findings: each kind
 * of problem per host, with the requests that show it. One click records
 * it as a finding. Requests that carry a JSON Web Token can be tried
 * against well-known signing secrets, offline.
 */

import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { Observation, Observations } from '@/api/observationTypes'
import { observationsApi } from '@/api/resources'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import { useUiStore } from '@/stores/ui'

interface Props {
  query?: string
}

const props = withDefaults(defineProps<Props>(), { query: '' })
const emit = defineEmits<{ recorded: [id: number] }>()

const router = useRouter()
const ui = useUiStore()

const found = ref<Observations | null>(null)
const open = ref<string | null>(null)
const busy = ref<boolean>(false)
const answer = ref<{ bad: boolean; text: string } | null>(null)

/**
 * Whether a haystack matches the findings search, so the passive section
 * narrows with the list above it instead of always showing.
 */
function matches(...parts: (string | null | undefined)[]): boolean {
  const needle = props.query.trim().toLowerCase()

  return !needle || parts.some((part) => (part ?? '').toLowerCase().includes(needle))
}

const waiting = computed<Observation[]>(() =>
  (found.value?.items ?? []).filter((item) => item.finding_id === null && matches(item.title, item.host, item.kind, item.text)),
)

const showTokens = computed<boolean>(() => Boolean(found.value?.tokens.length) && matches('Signed tokens in use', 'jwt', 'token'))

async function load(): Promise<void> {
  found.value = await observationsApi.list().catch(() => null)
}

function key(item: Observation): string {
  return `${item.kind} ${item.host}`
}

async function record(item: Observation): Promise<void> {
  busy.value = true

  try {
    const { finding_id: id } = await observationsApi.record(item.kind, item.host)

    emit('recorded', id)
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function tryTokens(): Promise<void> {
  busy.value = true

  try {
    const results = await Promise.all((found.value?.tokens ?? []).slice(0, 5).map((id) => observationsApi.tokens(id)))
    const tokens = results.flatMap((result) => result.tokens)
    const weak = tokens.find((token) => token.weak_secret !== null)

    answer.value = weak
      ? { bad: true, text: `A token is signed with a well-known secret (${weak.weak_secret}). Anyone can sign their own.` }
      : { bad: false, text: `${results[0]?.tried ?? 0} common secrets tried, none fits.` }
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<template>
  <section v-if="found && (waiting.length || showTokens)" class="p-observed">
    <header>
      <h2>Already in your traffic</h2>
      <p>Spotted in the last {{ found.read.toLocaleString() }} requests. Nothing was sent.</p>
    </header>

    <ul>
      <li v-for="item in waiting" :key="key(item)">
        <div class="p-observed__row">
          <button type="button" class="p-observed__open" :aria-expanded="open === key(item)" @click="open = open === key(item) ? null : key(item)">
            <PSeverityMark :level="item.severity" />
            <span class="p-observed__title">{{ item.title }}</span>
            <span class="p-observed__host">{{ item.host }}</span>
            <span class="p-observed__count">{{ item.count }}×</span>
          </button>
          <PButton :disabled="busy" @click="record(item)">Record</PButton>
        </div>
        <div v-if="open === key(item)" class="p-observed__more">
          <p>{{ item.text }}</p>
          <button v-for="example in item.examples" :key="example.flow_id" type="button" @click="router.push({ path: '/proxy', query: { flow: String(example.flow_id) } })">
            <span>{{ example.path }}</span><small>{{ example.evidence }}</small>
          </button>
          <p><b>Fix.</b> {{ item.fix }}</p>
        </div>
      </li>
      <li v-if="showTokens">
        <div class="p-observed__row">
          <span class="p-observed__open"><PIcon name="lock" :size="14" /><span class="p-observed__title">Signed tokens in use</span><span class="p-observed__host" :class="{ 'is-bad': answer?.bad }">{{ answer?.text ?? 'Worth a try with secrets everybody knows. Stays on this machine.' }}</span></span>
          <PButton :disabled="busy" @click="tryTokens">Try them</PButton>
        </div>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.p-observed {
  margin-top: 24px;
}

.p-observed header {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 4px 10px;
  margin-bottom: 8px;
}

.p-observed h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
}

.p-observed header p {
  margin: 0;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-observed ul {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-observed li {
  box-shadow: inset 0 -1px 0 var(--line);
}

.p-observed__row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-observed__open {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 44px;
  text-align: left;
}

.p-observed__open > :deep(svg) {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-observed__title {
  flex-shrink: 0;
  max-width: 60%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13.5px;
}

.p-observed__host {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-observed__host.is-bad {
  color: var(--err);
}

.p-observed__count {
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-observed__more {
  display: grid;
  gap: 8px;
  padding: 0 0 16px 26px;
  font-size: 13px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-observed__more p {
  max-width: 76ch;
  margin: 0;
}

.p-observed__more b {
  font-weight: 500;
  color: var(--fg);
}

.p-observed__more button {
  display: grid;
  gap: 1px;
  padding: 6px 10px;
  border-radius: var(--r-2);
  background: var(--hover);
  text-align: left;
  color: var(--fg);
}

.p-observed__more button:hover {
  background: var(--selected);
}

.p-observed__more button > * {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-observed__more small {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-faint);
}
</style>
