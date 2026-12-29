<script setup lang="ts">
/**
 * What is worth attention on a host, the worst first: why, how to fix it,
 * and one click to keep it as a finding.
 */

import { ref } from 'vue'
import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import type { ReconCheck } from '@/api/reconTypes'
import { useReconStore } from '@/stores/recon'
import { useUiStore } from '@/stores/ui'

interface Props {
  issues:  ReconCheck[]
  running: boolean
}

defineProps<Props>()

const recon = useReconStore()
const ui = useUiStore()
const router = useRouter()

const busy = ref<string | null>(null)

async function record(check: ReconCheck): Promise<void> {
  busy.value = check.id

  try {
    await recon.record(check.id)
    ui.notify('Finding recorded')
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = null
  }
}
</script>

<template>
  <ul class="p-rissues">
    <li v-for="check in issues" :key="check.id">
      <PSeverityMark :level="check.severity" />
      <div>
        <strong>{{ check.title }}<small v-if="check.suspected">Suspected, needs proof</small></strong>
        <span class="sr-only">{{ check.severity }}</span>
        <p>{{ check.text }}</p>
        <p v-if="check.fix" class="is-fix">{{ check.fix }}</p>
      </div>
      <PButton v-if="check.finding_id" size="sm" @click="router.push({ path: '/targets', query: { finding: String(check.finding_id) } })">Open finding</PButton>
      <PButton v-else size="sm" :disabled="running || busy === check.id" :title="running ? 'Available once the run ends' : undefined" @click="record(check)">Record finding</PButton>
    </li>
  </ul>
</template>

<style scoped>
.p-rissues {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-rissues li {
  display: grid;
  grid-template-columns: 14px minmax(0, 1fr) auto;
  gap: 14px;
  align-items: start;
  padding: 16px 0;
}

.p-rissues li + li {
  border-top: 1px solid var(--line-soft);
}

.p-rissues li > svg {
  margin-top: 4px;
}

.p-rissues strong {
  font-size: var(--t-md);
  font-weight: 500;
}

.p-rissues small {
  margin-left: 10px;
  font-size: var(--t-base);
  font-weight: 400;
  color: var(--warn);
}

.p-rissues p {
  max-width: 76ch;
  margin: 4px 0 0;
  overflow-wrap: anywhere;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-rissues .is-fix {
  color: var(--fg-faint);
}

@container (max-width: 560px) {
  .p-rissues li {
    grid-template-columns: 14px minmax(0, 1fr);
  }

  .p-rissues li > :last-child {
    grid-column: 2;
    justify-self: start;
  }
}
</style>
