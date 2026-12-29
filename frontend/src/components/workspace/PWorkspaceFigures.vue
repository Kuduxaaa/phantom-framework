<script setup lang="ts">
/**
 * The workspace in four figures: findings, targets, captured requests and
 * scans, each with the one thing worth knowing about it, and each a way
 * into its page. They share one row and no frame: the page is theirs.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import type { Workspace } from '@/types'
import { fmtRel } from '@/utils/time'

interface Props {
  workspace:    Workspace
  requests: number
  hosts:    number
}

const props = defineProps<Props>()

const router = useRouter()
const findings = useFindingsStore()
const targets = useTargetsStore()
const scans = useScansStore()

interface Figure {
  label: string
  value: number
  note:  string
  to:    string
}

const severe = computed<string>(() => {
  const count = (level: string) => findings.items.filter((item) => item.severity === level).length
  const parts = [[count('CRITICAL'), 'critical'], [count('HIGH'), 'high']].filter(([value]) => value)

  return parts.map(([value, name]) => `${value} ${name}`).join(', ')
})

const untested = computed<number>(() => targets.items.filter((item) => item.status !== 'ARCHIVED' && !item.last_scanned_at).length)

const figures = computed<Figure[]>(() => [
  { label: 'Findings', value: props.workspace.stats.findings, note: severe.value, to: '/targets' },
  { label: 'Targets',  value: props.workspace.stats.targets,  note: untested.value ? `${untested.value} not scanned` : '', to: '/targets' },
  { label: 'Requests', value: props.requests,             note: props.hosts ? `${props.hosts} ${props.hosts === 1 ? 'host' : 'hosts'}` : '', to: '/proxy' },
  { label: 'Scans',    value: scans.items.length,         note: props.workspace.stats.scans_running ? `${props.workspace.stats.scans_running} running` : scans.items[0] ? fmtRel(scans.items[0].created_at) : '', to: '/scans' },
])
</script>

<template>
  <section class="p-figures" aria-label="Workspace overview">
    <button v-for="figure in figures" :key="figure.label" type="button" @click="router.push(figure.to)">
      <span class="p-figures__label">{{ figure.label }}</span>
      <span class="p-figures__value"><strong>{{ figure.value.toLocaleString() }}</strong><small v-if="figure.note">{{ figure.note }}</small></span>
    </button>
  </section>
</template>

<style scoped>
.p-figures {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin-inline: -12px;
}

.p-figures button {
  display: grid;
  gap: 4px;
  min-width: 0;
  padding: 8px 12px;
  border-radius: var(--r-3);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-figures button:hover {
  background: var(--hover);
}

.p-figures button:focus-visible {
  outline-offset: -2px;
}

.p-figures__label {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-figures__value {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0 10px;
  min-width: 0;
}

.p-figures strong {
  font-size: var(--t-3xl);
  font-weight: 500;
  line-height: 1.2;
  letter-spacing: -0.03em;
  font-variant-numeric: tabular-nums;
}

.p-figures small {
  min-width: 0;
  overflow: hidden;
  font-size: var(--t-base);
  color: var(--fg-faint);
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 899.98px) {
  .p-figures {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
