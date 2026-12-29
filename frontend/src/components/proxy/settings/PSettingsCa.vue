<script setup lang="ts">
/**
 * CA certificate card: download link for the public certificate of the
 * interception authority and how to trust it, its SHA-256 fingerprint
 * and validity, and a warning when it should be replaced (made by an
 * older version without a Subject Key Identifier, or close to expiry).
 * Regenerate replaces it after a confirmation in place; browsers must
 * then trust the new certificate. The private key never leaves the
 * backend.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSettingsCard from './PSettingsCard.vue'
import { proxyApi } from '@/api/resources'
import type { ProxyCaInfo } from '@/api/proxyTypes'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'

const TEXT = [
  'Phantom signs certificates for the sites you visit with its own authority. Trust it in',
  'your browser or system store to inspect HTTPS. Only the public certificate is',
  'exported; the private key stays on the backend.',
].join(' ')

const proxy = useProxyStore()
const ui = useUiStore()

const info = ref<ProxyCaInfo | null>(null)
const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)

const expires = computed<string>(() => (info.value ? new Date(info.value.not_after).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : ''))

onMounted(async () => {
  try {
    info.value = await proxyApi.ca()
  } catch {
    info.value = null
  }
})

async function regenerate(): Promise<void> {
  busy.value = true

  try {
    info.value = await proxyApi.regenerateCa()
    confirming.value = false
    ui.notify('New CA created · download it and trust it in your browsers again')
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PSettingsCard icon="lock" title="CA certificate" :text="TEXT">
    <div class="p-settings-ca">
      <a v-if="proxy.status?.ca_cert_url" class="p-settings-ca__download" :href="proxy.status.ca_cert_url" download>
        <PIcon name="lock" :size="14" />
        Download phantom-ca.pem
      </a>

      <span class="p-settings-ca__hint">Firefox: Settings → Certificates → Import. Chrome / system: open the file and trust it for websites.</span>
    </div>

    <p v-if="info?.renew" class="p-settings-ca__warn" role="status">
      <PIcon name="shield" :size="14" />
      <span>{{ info.renew }}. Regenerate it, then trust the new certificate.</span>
    </p>

    <dl v-if="info" class="p-settings-ca__facts">
      <dt>SHA-256</dt>
      <dd class="is-mono">{{ info.fingerprint }}</dd>
      <dt>Valid until</dt>
      <dd>{{ expires }}</dd>
    </dl>

    <div class="p-settings-ca__regen">
      <template v-if="confirming">
        <span>Browsers that trust the current CA will refuse sites until they trust the new one.</span>
        <PButton variant="ghost" size="sm" :disabled="busy" @click="confirming = false">Keep</PButton>
        <PButton variant="accent" size="sm" :disabled="busy" @click="regenerate">{{ busy ? 'Creating…' : 'Create a new CA' }}</PButton>
      </template>

      <PButton v-else variant="ghost" size="sm" @click="confirming = true">Regenerate CA…</PButton>
    </div>
  </PSettingsCard>
</template>

<style scoped>
.p-settings-ca {
  display: flex;
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
}

.p-settings-ca__download {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 36px;
  padding: 0 16px;
  border-radius: var(--r-3);
  background: var(--fg);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--bg);
  transition:
    transform var(--dur-fast) var(--ease-out),
    opacity var(--dur-fast) var(--ease);
}

.p-settings-ca__download:hover {
  opacity: 0.9;
}

.p-settings-ca__download:active {
  transform: scale(0.97);
}

.p-settings-ca__hint {
  flex: 1;
  min-width: 220px;
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-settings-ca__warn {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: color-mix(in srgb, var(--warn) 10%, transparent);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--warn);
}

.p-settings-ca__facts {
  display: grid;
  grid-template-columns: 92px minmax(0, 1fr);
  gap: 6px 12px;
  margin: 0;
  font-size: var(--t-base);
}

.p-settings-ca__facts dt {
  color: var(--fg-faint);
}

.p-settings-ca__facts dd {
  margin: 0;
  min-width: 0;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-settings-ca__facts .is-mono {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-settings-ca__regen {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-settings-ca__regen > span {
  flex: 1 1 240px;
}

@media (max-width: 639.98px) {
  .p-settings-ca__facts {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
