<script setup lang="ts">
/**
 * What went wrong with a scan, when something did: hosts it refused as
 * out of scope, and why it failed.
 */

import type { ScanViewState } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

defineProps<Props>()
</script>

<template>
  <section v-if="scan.error_message || state.blockedHosts.value.length" class="p-scan-notes">
    <p v-if="scan.error_message" class="is-error">{{ scan.error_message }}</p>
    <p v-if="state.blockedHosts.value.length" class="is-warn">
      Refused {{ state.blockedHosts.value.length }} out-of-scope {{ state.blockedHosts.value.length === 1 ? 'host' : 'hosts' }}:
      <code>{{ state.blockedHosts.value.join(', ') }}</code>
    </p>
  </section>
</template>

<style scoped>
.p-scan-notes {
  display: grid;
  gap: 8px;
}

.p-scan-notes p {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: 12.5px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}

.p-scan-notes .is-warn {
  color: var(--sev-medium);
  background: color-mix(in srgb, var(--sev-medium) 9%, transparent);
}

.p-scan-notes .is-error {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-scan-notes code {
  font-family: var(--font-mono);
  font-size: 12px;
}
</style>
