<script setup lang="ts">
/**
 * The global "skip verification for every host" switch. Turning it on
 * takes a second, explicit click in place (no dialog); turning it off is
 * immediate. While on, a warning stays visible.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useUpstreamTlsStore } from '@/stores/upstreamTls'

const tls = useUpstreamTlsStore()

const confirming = ref<boolean>(false)

async function enable(): Promise<void> {
  if (await tls.save({ allow_insecure: true })) {
    confirming.value = false
  }
}
</script>

<template>
  <div class="p-tls-global" :class="{ 'is-on': tls.settings?.allow_insecure }">
    <div class="p-tls-global__text">
      <strong>{{ tls.settings?.allow_insecure ? 'Verification is off for every host' : 'Skip verification for every host' }}</strong>
      <span>
        {{
          tls.settings?.allow_insecure
            ? 'The proxy, replay and scans accept any certificate, including an attacker\'s. Use host exceptions instead.'
            : 'Only for isolated lab targets. Any certificate, including an attacker\'s, would be accepted.'
        }}
      </span>
    </div>

    <button v-if="tls.settings?.allow_insecure" type="button" class="p-tls-global__button is-safe" :disabled="tls.saving" @click="tls.save({ allow_insecure: false })">
      <PIcon name="lock" :size="13" />
      Verify again
    </button>

    <div v-else-if="confirming" class="p-tls-global__confirm">
      <button type="button" class="p-tls-global__button" @click="confirming = false">Cancel</button>
      <button type="button" class="p-tls-global__button is-danger" :disabled="tls.saving" @click="enable">Turn off verification</button>
    </div>

    <button v-else type="button" class="p-tls-global__button" @click="confirming = true">Turn off…</button>
  </div>
</template>

<style scoped>
.p-tls-global {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 14px 16px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  transition: box-shadow var(--dur) var(--ease), background-color var(--dur) var(--ease);
}

.p-tls-global.is-on {
  background: color-mix(in srgb, var(--err) 8%, var(--bg-sunken));
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--err) 40%, transparent);
}

.p-tls-global__text {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.p-tls-global__text strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-tls-global.is-on .p-tls-global__text strong {
  color: var(--err);
}

.p-tls-global__text span {
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-tls-global__confirm {
  display: flex;
  gap: 6px;
  animation: p-tls-confirm var(--dur) var(--ease-out);
}

.p-tls-global__button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  white-space: nowrap;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-tls-global__button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-tls-global__button.is-danger {
  color: var(--on-solid);
  background: var(--danger-solid);
  box-shadow: none;
}

.p-tls-global__button.is-danger:hover:not(:disabled) {
  background: var(--danger-solid-hover);
}

.p-tls-global__button.is-safe {
  color: var(--fg);
}

@keyframes p-tls-confirm {
  from {
    opacity: 0;
    transform: translateX(6px);
  }
}
</style>
