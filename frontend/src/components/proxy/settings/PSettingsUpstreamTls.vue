<script setup lang="ts">
/**
 * Upstream TLS card: how the proxy, replay and scans check the
 * certificates of the servers they connect to.
 *
 * Verification is on by default. Per-host exceptions, an extra trusted CA
 * and a guarded global switch cover authorized internal and staging
 * targets. Every change is saved on the backend immediately.
 */

import { computed, onMounted } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSettingsCard from './PSettingsCard.vue'
import PTlsCaBundle from './PTlsCaBundle.vue'
import PTlsExceptions from './PTlsExceptions.vue'
import PTlsGlobal from './PTlsGlobal.vue'
import { useUpstreamTlsStore } from '@/stores/upstreamTls'

const TEXT = [
  'Phantom checks the certificate of every server it connects to, as a browser would.',
  'Add an exception or trust an extra CA only for targets you are authorized to test.',
].join(' ')

const tls = useUpstreamTlsStore()

const summary = computed<string>(() => {
  const settings = tls.settings

  if (!settings) {
    return ''
  }

  if (settings.allow_insecure) {
    return 'Not verified'
  }

  const count = settings.insecure_hosts.length

  return count ? `Verified · ${count} ${count === 1 ? 'exception' : 'exceptions'}` : 'Verified'
})

onMounted(() => {
  void tls.load()
})
</script>

<template>
  <PSettingsCard icon="lock" title="Upstream TLS" :text="TEXT">
    <template v-if="tls.settings">
      <div class="p-tls__status" :class="{ 'is-off': tls.settings.allow_insecure }">
        <PIcon :name="tls.settings.allow_insecure ? 'close' : 'check'" :size="13" />
        {{ summary }}
      </div>

      <PTlsExceptions />
      <PTlsCaBundle />
      <PTlsGlobal />
    </template>

    <div v-else-if="tls.loadError" class="p-tls__error">
      Could not load the TLS settings: {{ tls.loadError }}
      <button type="button" @click="tls.load()">Retry</button>
    </div>

    <div v-else class="p-tls__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>
  </PSettingsCard>
</template>

<style scoped>
.p-tls__status {
  align-self: flex-start;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 12%, transparent);
}

.p-tls__status.is-off {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 12%, transparent);
}

.p-tls__error {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: var(--t-base);
  color: var(--err);
}

.p-tls__error button {
  font-weight: 500;
  color: var(--fg);
}

.p-tls__loading {
  display: grid;
  gap: 10px;
}

.p-tls__loading span {
  height: var(--ctl);
  border-radius: var(--r-3);
}
</style>
