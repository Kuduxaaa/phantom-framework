<script setup lang="ts">
/**
 * Host exceptions for upstream certificate verification: an input that
 * accepts a host, `*.suffix` or a pasted URL, and the saved patterns,
 * each removable. Changes are saved immediately.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useUpstreamTlsStore } from '@/stores/upstreamTls'
import { normalizeHostPattern } from '@/utils/upstreamTls'

const tls = useUpstreamTlsStore()

const draft = ref<string>('')
const touched = ref<boolean>(false)

const parsed = computed(() => normalizeHostPattern(draft.value))
const error = computed<string | null>(() => (touched.value && draft.value && 'error' in parsed.value ? parsed.value.error : null))
const hosts = computed<string[]>(() => tls.settings?.insecure_hosts ?? [])

async function add(): Promise<void> {
  touched.value = true

  if ('error' in parsed.value) {
    return
  }

  if (await tls.addException(parsed.value.pattern)) {
    draft.value = ''
    touched.value = false
  }
}
</script>

<template>
  <div class="p-tls-hosts">
    <span class="p-tls-hosts__label">Host exceptions</span>

    <form class="p-tls-hosts__add" :class="{ 'is-invalid': error }" @submit.prevent="add">
      <input
        v-model="draft"
        type="text"
        spellcheck="false"
        autocomplete="off"
        placeholder="staging.example.com or *.internal.test"
        aria-label="Host to skip verification for"
        @blur="touched = true"
      />
      <button type="submit" :disabled="!draft.trim() || tls.saving">Add</button>
    </form>

    <p v-if="error" class="p-tls-hosts__error">{{ error }}</p>

    <ul v-if="hosts.length" class="p-tls-hosts__list">
      <li v-for="host in hosts" :key="host">
        <PIcon name="globe" :size="13" />
        <span class="p-tls-hosts__host">{{ host }}</span>
        <button type="button" :aria-label="`Verify ${host} again`" title="Verify again" :disabled="tls.saving" @click="tls.removeException(host)">
          <PIcon name="close" :size="12" />
        </button>
      </li>
    </ul>

    <p v-else class="p-tls-hosts__empty">No exceptions. Every upstream certificate is verified.</p>
  </div>
</template>

<style scoped>
.p-tls-hosts {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-tls-hosts__label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-tls-hosts__add {
  display: flex;
  height: var(--ctl);
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-tls-hosts__add:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-tls-hosts__add.is-invalid {
  box-shadow: inset 0 0 0 1px var(--err);
}

.p-tls-hosts__add input {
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

.p-tls-hosts__add input::placeholder {
  color: var(--fg-faint);
}

.p-tls-hosts__add button {
  padding: 0 16px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  box-shadow: inset 1px 0 0 var(--line);
  transition: background-color var(--dur-fast) var(--ease), opacity var(--dur-fast) var(--ease);
}

.p-tls-hosts__add button:hover:not(:disabled) {
  background: var(--hover);
}

.p-tls-hosts__add button:disabled {
  opacity: 0.4;
}

.p-tls-hosts__error {
  margin: -4px 0 0;
  font-size: var(--t-sm);
  color: var(--err);
}

.p-tls-hosts__list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-tls-hosts__list li {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 30px;
  padding: 0 4px 0 10px;
  border-radius: var(--r-2);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg-faint);
  animation: p-tls-in var(--dur) var(--ease-out);
}

.p-tls-hosts__host {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-tls-hosts__list button {
  width: 22px;
  height: 22px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
  position: relative;
}

.p-tls-hosts__list button::after {
  content: '';
  position: absolute;
  inset: -1px -1px;
}

.p-tls-hosts__list button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-tls-hosts__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

@keyframes p-tls-in {
  from {
    opacity: 0;
    transform: scale(0.96);
  }
}
</style>
