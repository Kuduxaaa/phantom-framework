<script setup lang="ts">
/**
 * A failed request's error, shared by the inspector and the repeater.
 *
 * When the upstream certificate could not be verified, it offers to skip
 * verification for that host in one click (saved in Upstream TLS
 * settings) and says to resend; the request itself is never retried
 * silently. With `answered` an answer did arrive and is shown below it.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useUpstreamTlsStore } from '@/stores/upstreamTls'
import { coveredBy, isTlsFailure } from '@/utils/upstreamTls'

interface Props {
  error: string
  host?: string | null
  answered?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  host:     null,
  answered: false,
})

const tls = useUpstreamTlsStore()

const tlsFailure = computed<boolean>(() => isTlsFailure(props.error))
const reason = computed<string>(() => (tlsFailure.value ? props.error.split('. The request')[0] ?? props.error : props.error))
const covered = computed<string | null>(() => (props.host && tls.settings ? coveredBy(tls.settings.insecure_hosts, props.host) : null))
</script>

<template>
  <div class="p-failure" :class="{ 'is-tls': tlsFailure, 'is-note': answered }">
    <div class="p-failure__line">
      <PIcon :name="tlsFailure ? 'lock' : 'close'" :size="13" />
      <span><template v-if="!answered">Request failed: </template>{{ reason }}</span>
    </div>

    <div v-if="tlsFailure && host" class="p-failure__tls">
      <p v-if="covered">{{ host }} is now covered by the exception <b>{{ covered }}</b>. Send the request again.</p>

      <template v-else>
        <p>The request was not sent. If you are authorized to test <b>{{ host }}</b>, skip certificate checks for it, or trust its CA in Proxy settings.</p>
        <button type="button" :disabled="tls.saving" @click="tls.addException(host)">Skip verification for {{ host }}</button>
      </template>
    </div>
  </div>
</template>

<style scoped>
.p-failure {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  font-size: var(--t-base);
}

.p-failure.is-note {
  flex: none;
  padding: 9px 14px;
  border-bottom: 1px solid var(--line);
}

.p-failure__line {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  line-height: 1.5;
  color: var(--err);
}

.p-failure__line :deep(svg) {
  flex-shrink: 0;
  margin-top: 3px;
}

.p-failure__tls {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-failure__tls p {
  margin: 0;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-failure__tls b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-failure__tls button {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-failure__tls button:hover:not(:disabled) {
  background: var(--hover);
}
</style>
