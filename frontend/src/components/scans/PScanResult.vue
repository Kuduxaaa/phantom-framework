<script setup lang="ts">
/**
 * What a finished scan came to: the findings it recorded, most severe
 * first, or what an empty result does and does not mean, with a way on.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import PFindingLines from '@/components/findings/PFindingLines.vue'
import { useFindingsStore } from '@/stores/findings'
import type { ScanRecord, Severity } from '@/types'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

const router = useRouter()
const findings = useFindingsStore()

const found = computed(() => findings.items
  .filter((item) => item.scan_id === props.scan.id)
  .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)))

const nothing = computed<string>(() => {
  if (props.scan.status !== 'COMPLETED') {
    return 'It stopped before it recorded anything.'
  }

  if (props.scan.findings_count) {
    return 'Its findings were recorded before or have been deleted.'
  }

  return !props.scan.engines.includes('signature')
    ? 'This scan only looked for pages; no signature was run.'
    : 'No signature matched. That says nothing about access control or business logic: look at those by hand, or ask the agent.'
})

function open(id: number): void {
  findings.inspect(id)
  void router.push('/findings')
}
</script>

<template>
  <section class="p-block">
    <header class="p-block__head">
      <h2>Findings <span v-if="found.length">{{ found.length }}</span></h2>
    </header>
    <PFindingLines v-if="found.length" :findings="found" @open="open" />
    <p v-else class="p-block__empty">{{ nothing }}</p>
  </section>
</template>
