<script setup lang="ts">
/**
 * A run in four numbers, each opening the part of the page it counts.
 */

import { computed } from 'vue'
import type { ReconRun } from '@/api/reconTypes'
import { counted } from '@/utils/scanView'
import { reconIssues } from '@/utils/recon'

type Tab = 'overview' | 'names' | 'archive'

interface Props {
  run: ReconRun
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [tab: Tab] }>()

interface Tile {
  tab:   Tab
  label: string
  value: number | null
  text:  string
  warn?: boolean
}

/**
 * Why a number is missing: the step still goes, was not part of the run,
 * or did not apply.
 */
function without(name: string): string {
  const step = props.run.steps.find((item) => item.name === name)

  return !step ? 'Not in this run' : step.state === 'waiting' || step.state === 'running' ? 'Running' : step.state === 'skipped' ? 'Does not apply' : 'Failed'
}

const tiles = computed<Tile[]>(() => {
  const { subdomains, ports, archive } = props.run.result
  const issues = reconIssues(props.run.checks)
  const serious = issues.filter((check) => ['critical', 'high', 'medium'].includes(check.severity)).length
  const live = subdomains?.names.filter((item) => item.addresses.length).length ?? 0
  const notable = archive?.urls.filter((item) => item.notable).length ?? 0

  return [
    { tab: 'overview', label: 'Issues', value: issues.length, text: serious ? `${serious} medium or higher` : issues.length ? 'Low or info' : 'None found', warn: serious > 0 },
    { tab: 'names', label: 'Subdomains', value: subdomains?.total ?? null, text: subdomains ? `${live} live` : without('subdomains') },
    { tab: 'overview', label: 'Open ports', value: ports?.open.length ?? null, text: ports ? (ports.checked === 1 ? 'the one you named' : `of ${ports.checked} tried`) : without('ports') },
    { tab: 'archive', label: 'Old addresses', value: archive?.total ?? null, text: archive ? `${notable} worth a look` : without('archive') },
  ]
})
</script>

<template>
  <div class="p-rglance">
    <button v-for="tile in tiles" :key="tile.label" type="button" :disabled="tile.value === null" @click="emit('open', tile.tab)">
      <span>{{ tile.label }}</span>
      <strong :class="{ 'is-none': tile.value === null }">{{ tile.value === null ? '–' : tile.value.toLocaleString() }}</strong>
      <small :class="{ 'is-warn': tile.warn }">{{ tile.text }}</small>
    </button>
  </div>
</template>

<style scoped>
.p-rglance {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin-inline: -12px;
}

.p-rglance button {
  padding: 8px 12px;
  border-radius: var(--r-3);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-rglance button:hover:not(:disabled) {
  background: var(--hover);
}

.p-rglance button:disabled {
  cursor: default;
}

.p-rglance button:focus-visible {
  outline-offset: -2px;
}

.p-rglance :is(span, strong, small) {
  display: block;
}

.p-rglance span {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-rglance strong {
  margin: 4px 0 0;
  font-size: var(--t-3xl);
  font-weight: 500;
  letter-spacing: -0.03em;
  line-height: 1.2;
  font-variant-numeric: tabular-nums;
}

.p-rglance .is-none {
  color: var(--fg-faint);
}

.p-rglance small {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rglance .is-warn {
  color: var(--warn);
}

@container (max-width: 720px) {
  .p-rglance {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
