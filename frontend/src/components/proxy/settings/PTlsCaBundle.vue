<script setup lang="ts">
/**
 * Extra trusted CA: the path of a PEM file on the backend host, trusted in
 * addition to the system store. The safer alternative to an exception
 * for internal or staging authorities. Saved with the button or Enter.
 */

import { computed, ref, watch } from 'vue'
import { useUpstreamTlsStore } from '@/stores/upstreamTls'

const tls = useUpstreamTlsStore()

const path = ref<string>('')

const saved = computed<string>(() => tls.settings?.ca_bundle ?? '')
const dirty = computed<boolean>(() => path.value.trim() !== saved.value)

watch(saved, (value) => {
  path.value = value
}, { immediate: true })

async function apply(): Promise<void> {
  const value = path.value.trim()

  await tls.save({ ca_bundle: value || null })
}
</script>

<template>
  <div class="p-tls-ca">
    <span class="p-tls-ca__label">Extra CA bundle</span>

    <form class="p-tls-ca__row" @submit.prevent="apply">
      <input
        v-model="path"
        type="text"
        spellcheck="false"
        autocomplete="off"
        placeholder="/etc/ssl/internal-ca.pem"
        aria-label="CA bundle path on the backend host"
      />
      <button v-if="dirty" type="submit" :disabled="tls.saving">Save</button>
      <button v-else-if="saved" type="button" :disabled="tls.saving" @click="path = ''; apply()">Clear</button>
    </form>

    <p class="p-tls-ca__hint">A PEM file on the machine running Phantom. Trusting the authority keeps verification on, unlike an exception.</p>
  </div>
</template>

<style scoped>
.p-tls-ca {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-tls-ca__label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-tls-ca__row {
  display: flex;
  height: var(--ctl);
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-tls-ca__row:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-tls-ca__row input {
  flex: 1;
  min-width: 0;
  padding: 0 12px;
  border: 0;
  outline: none;
  background: transparent;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tls-ca__row input::placeholder {
  color: var(--fg-faint);
}

.p-tls-ca__row button {
  padding: 0 16px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  box-shadow: inset 1px 0 0 var(--line);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-tls-ca__row button:hover:not(:disabled) {
  background: var(--hover);
}

.p-tls-ca__hint {
  margin: 0;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
