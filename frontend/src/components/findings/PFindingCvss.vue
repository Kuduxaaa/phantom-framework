<script setup lang="ts">
/**
 * A finding's CVSS: the vector, its score, version and whether the score
 * was computed or provided. Editing picks v3.1 or v4.0 base metrics with
 * the score computed as you choose (`utils/cvss`, `utils/cvss4`); for
 * v4.0, threat and environmental metrics can be added after the base
 * ones (`E:P/CR:H`) and take part in the score. The finding's severity
 * follows the score unless it was set by hand; when the two disagree the
 * severity is shown as a deliberate adjustment, not a contradiction.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import type { Finding } from '@/types'
import { baseScore31, parseVector, severityOf, V31_METRICS, V40_METRICS, vectorOf, type CvssVersion } from '@/utils/cvss'
import { score40 } from '@/utils/cvss4'

interface Props {
  finding: Finding
  busy:    boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  save: [change: { cvss_vector: string | null; cvss_score: string | null }]
}>()

const LABELS: Record<string, string> = {
  AV: 'Attack vector', AC: 'Attack complexity', PR: 'Privileges required', UI: 'User interaction',
  S: 'Scope', C: 'Confidentiality', I: 'Integrity', A: 'Availability',
}

const LABELS_40: Record<string, string> = {
  AV: 'Attack vector', AC: 'Attack complexity', AT: 'Attack requirements', PR: 'Privileges required', UI: 'User interaction',
  VC: 'Confidentiality (vulnerable system)', VI: 'Integrity (vulnerable system)', VA: 'Availability (vulnerable system)',
  SC: 'Confidentiality (subsequent systems)', SI: 'Integrity (subsequent systems)', SA: 'Availability (subsequent systems)',
}

const VERSIONS: { value: CvssVersion; label: string }[] = [{ value: '3.1', label: 'v3.1' }, { value: '4.0', label: 'v4.0' }]

const editing = ref<boolean>(false)
const version = ref<CvssVersion>('3.1')
const metrics = ref<Record<string, string>>({})
const extras = ref<string>('')

function titled(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1).toLowerCase()
}

const baseRating = computed<string | null>(() => {
  const score = Number(props.finding.cvss_score)

  return props.finding.cvss_score !== null && props.finding.cvss_score !== undefined && !Number.isNaN(score) ? severityOf(score) : null
})

const adjusted = computed<boolean>(() => baseRating.value !== null && baseRating.value !== props.finding.severity.toLowerCase())

const draftVector = computed<string>(() => {
  const base = vectorOf(version.value, metrics.value)
  const more = version.value === '4.0' ? extras.value.trim().replace(/^\/+|\/+$/g, '') : ''

  return more ? `${base}/${more}` : base
})
const parsed = computed(() => parseVector(draftVector.value))
const draftScore = computed<number | null>(() => {
  if (!parsed.value.value) return null

  return parsed.value.value.version === '3.1' ? baseScore31(parsed.value.value.metrics) : score40(parsed.value.value.metrics)
})

function start(): void {
  const current = props.finding.cvss_vector ? parseVector(props.finding.cvss_vector).value : null

  const base = current?.version === '4.0' ? V40_METRICS : V31_METRICS

  version.value = current?.version ?? '3.1'
  metrics.value = current ? Object.fromEntries(Object.entries(current.metrics).filter(([key]) => key in base)) : {}
  extras.value = current?.version === '4.0' ? Object.entries(current.metrics).filter(([key]) => !(key in base)).map(([key, value]) => `${key}:${value}`).join('/') : ''
  editing.value = true
}

function save(): void {
  if (draftScore.value === null) return

  emit('save', { cvss_vector: draftVector.value, cvss_score: null })
  editing.value = false
}

function clear(): void {
  emit('save', { cvss_vector: null, cvss_score: null })
  editing.value = false
}
</script>

<template>
  <section class="p-cvss">
    <h3>CVSS</h3>

    <div v-if="!editing" class="p-cvss__current">
      <template v-if="finding.cvss_vector">
        <strong>{{ finding.cvss_score }}</strong>
        <span v-if="baseRating" class="p-cvss__rating">{{ titled(baseRating) }}</span>
        <code>{{ finding.cvss_vector }}</code>
        <small>v{{ finding.cvss_version }} · {{ finding.cvss_source === 'computed' ? 'computed from the vector' : 'score as provided' }}</small>
      </template>
      <span v-else class="p-cvss__none">{{ finding.cvss_score ? `${finding.cvss_score} (no vector)` : 'No vector' }}</span>
      <PButton variant="ghost" size="sm" :disabled="busy" @click="start">{{ finding.cvss_vector ? 'Edit' : 'Score' }}</PButton>
    </div>

    <p v-if="!editing && adjusted" class="p-cvss__adjusted">Severity is set to {{ titled(finding.severity) }}; the CVSS base rates it {{ titled(baseRating!) }}.</p>

    <form v-if="editing" class="p-cvss__editor" @submit.prevent="save" @keydown.esc.stop="editing = false">
      <PSegmented v-model="version" :options="VERSIONS" label="CVSS version" @update:model-value="metrics = {}" />

      <template v-if="version === '3.1'">
        <div v-for="(values, key) in V31_METRICS" :key="key" class="p-cvss__metric">
          <span>{{ LABELS[key] }}</span>
          <PSegmented :model-value="metrics[key] ?? ''" :options="values.map((value) => ({ value, label: value }))" :label="LABELS[key] ?? key" @update:model-value="(value: string) => (metrics = { ...metrics, [key]: value })" />
        </div>
      </template>

      <template v-else>
        <div v-for="(values, key) in V40_METRICS" :key="key" class="p-cvss__metric">
          <span>{{ LABELS_40[key] }}</span>
          <PSegmented :model-value="metrics[key] ?? ''" :options="values.map((value) => ({ value, label: value }))" :label="LABELS_40[key] ?? key" @update:model-value="(value: string) => (metrics = { ...metrics, [key]: value })" />
        </div>
        <label class="p-cvss__field">
          <span>Threat and environmental (optional)</span>
          <input v-model="extras" spellcheck="false" placeholder="E:P/CR:H/MAV:L" />
        </label>
      </template>

      <footer>
        <span class="p-cvss__draft">
          <template v-if="draftScore !== null"><strong>{{ draftScore.toFixed(1) }}</strong> {{ severityOf(draftScore) }}</template>
          <template v-else>{{ parsed.error ?? 'Pick every metric' }}</template>
        </span>
        <PButton v-if="finding.cvss_vector" variant="ghost" size="sm" type="button" @click="clear">Remove</PButton>
        <PButton variant="ghost" size="sm" type="button" @click="editing = false">Cancel</PButton>
        <PButton variant="accent" size="sm" type="submit" :disabled="draftScore === null || busy">Save</PButton>
      </footer>
    </form>
  </section>
</template>

<style scoped src="./finding-cvss.css"></style>

<style scoped>
.p-cvss__rating {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-cvss__adjusted {
  margin: 6px 0 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
