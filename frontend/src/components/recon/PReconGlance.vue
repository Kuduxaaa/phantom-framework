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

  return !step ? 'Did not ask' : step.state === 'waiting' || step.state === 'running' ? 'Looking' : step.state === 'skipped' ? 'Not a thing here' : 'Left on read'
}

const tiles = computed<Tile[]>(() => {
  const { subdomains, ports, archive } = props.run.result
  const issues = reconIssues(props.run.checks)
  const serious = issues.filter((check) => ['critical', 'high', 'medium'].includes(check.severity)).length
  const live = subdomains?.names.filter((item) => item.addresses.length).length ?? 0
  const notable = archive?.urls.filter((item) => item.notable).length ?? 0

  return [
    { tab: 'overview', label: 'Issues', value: issues.length, text: serious ? `${serious} medium or higher` : issues.length ? 'Nothing scary' : 'Suspiciously tidy', warn: serious > 0 },
    { tab: 'names', label: 'Subdomains', value: subdomains?.total ?? null, text: subdomains ? `${live} live` : without('subdomains') },
    { tab: 'overview', label: 'Open ports', value: ports?.open.length ?? null, text: ports ? (ports.checked === 1 ? 'only the one you named' : `out of ${ports.checked} we tried`) : without('ports') },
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
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-rglance button {
  padding: 20px 24px;
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-rglance button + button {
  border-left: 1px solid var(--line);
}

.p-rglance button:hover:not(:disabled) {
  background: var(--hover);
}

.p-rglance button:disabled {
  cursor: default;
}

.p-rglance button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -3px;
  border-radius: var(--r-4);
}

.p-rglance :is(span, strong, small) {
  display: block;
}

.p-rglance span {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-rglance strong {
  margin: 8px 0 2px;
  font-size: var(--t-4xl);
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

  .p-rglance button {
    padding: 16px;
  }

  .p-rglance button:nth-child(odd) {
    border-left: 0;
  }

  .p-rglance button:nth-child(n + 3) {
    border-top: 1px solid var(--line);
  }
}
</style>
