<script setup lang="ts">
/**
 * What a finished scan came to: the findings it recorded, most severe
 * first, then what each engine did in a sentence.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import PFindingLines from '@/components/findings/PFindingLines.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useFindingsStore } from '@/stores/findings'
import type { ScanRecord, Severity } from '@/types'
import type { ScanStep } from '@/utils/scanView'

interface Props {
  scan:  ScanRecord
  steps: ScanStep[]
}

const props = defineProps<Props>()

const ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

const router = useRouter()
const findings = useFindingsStore()

const found = computed(() => findings.items
  .filter((item) => item.scan_id === props.scan.id)
  .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)))

function open(id: number): void {
  findings.inspect(id)
  void router.push('/findings')
}
</script>

<template>
  <section class="p-block">
    <header class="p-block__head">
      <h2>Found <span v-if="found.length">{{ found.length }}</span></h2>
    </header>
    <PFindingLines v-if="found.length" :findings="found" @open="open" />
    <p v-else class="p-block__empty">{{ scan.findings_count ? 'Its findings were recorded before or have been deleted.' : 'Nothing new. That covers only what the signatures look for.' }}</p>
  </section>

  <section v-if="steps.length" class="p-block">
    <header class="p-block__head"><h2>What it did</h2></header>
    <ol class="p-lines">
      <li v-for="step in steps" :key="step.title" class="p-line">
        <PIcon name="check" :size="14" />
        <span class="p-line__text">{{ step.title }}</span>
        <span class="p-line__meta">{{ step.detail }}</span>
      </li>
    </ol>
  </section>
</template>
