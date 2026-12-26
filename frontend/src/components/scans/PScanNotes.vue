<script setup lang="ts">
/**
 * What a scan could not do, when there is something: hosts it refused as
 * out of scope, addresses that asked for a sign-in, and why it failed.
 */

import { computed } from 'vue'
import type { ScanViewState } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'
import { counted } from '@/utils/scanView'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

const props = defineProps<Props>()

const closed = computed<number>(() => Number(props.scan.summary?.needs_sign_in ?? 0))
</script>

<template>
  <section v-if="scan.error_message || closed || state.blockedHosts.value.length" class="p-scan-notes">
    <p v-if="scan.error_message" class="is-error">{{ scan.error_message }}</p>
    <p v-if="closed" class="is-warn">{{ counted(closed, 'address', 'addresses') }} asked for a sign-in, and this scan had none. Choose a saved account in New scan to test behind it.</p>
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
