<script setup lang="ts">
/**
 * The finding's report for the platform it goes to: **Prepare report**
 * opens the draft with its readiness checks (`PReportDraftPanel`).
 */

import { ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PReportDraftPanel from './PReportDraftPanel.vue'
import { useVaultsStore } from '@/stores/vaults'
import type { Finding } from '@/types'

defineProps<{ finding: Finding }>()

const vaults = useVaultsStore()

const drafting = ref<boolean>(false)
</script>

<template>
  <section class="p-platform-report">
    <h3>Platform report</h3>
    <PButton variant="ghost" size="sm" :disabled="vaults.activeId === null" @click="drafting = true">Prepare report…</PButton>
    <PReportDraftPanel v-if="drafting && vaults.activeId !== null" :open="true" :vault-id="vaults.activeId" :finding-id="finding.id" @update:open="(value) => !value && (drafting = false)" />
  </section>
</template>

<style scoped>
.p-platform-report p {
  margin: 8px 0 0;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-platform-report strong {
  text-transform: capitalize;
  color: var(--fg);
}

.p-platform-report a {
  color: var(--fg);
}
</style>
