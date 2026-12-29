<script setup lang="ts">
/**
 * Passive lookups on the Assets page: ask a provider (certificate
 * transparency, SecurityTrails) about an in-scope domain. Names it
 * returns become discovered assets attributed to the provider; nothing
 * is sent to the target. Each provider shows today's quota; a keyed one
 * takes its key here (stored encrypted, never shown again).
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { assetProvidersApi } from '@/api/resources'
import type { AssetProvider } from '@/api/assetTypes'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const emit = defineEmits<{ done: [created: number]; cancel: [] }>()

const ui = useUiStore()
const workspace = useWorkspaceStore()
const targets = useTargetsStore()

const providers = ref<AssetProvider[]>([])
const chosen = ref<string>('crtsh')
const domain = ref<string>(targets.newest?.identifier ?? '')
const key = ref<string>('')
const working = ref<boolean>(false)

const provider = computed<AssetProvider | undefined>(() => providers.value.find((item) => item.name === chosen.value))
const options = computed(() => providers.value.map((item) => ({ value: item.name, label: item.title })))

async function load(): Promise<void> {
  providers.value = await assetProvidersApi.list().catch(() => [])
}

onMounted(load)

async function saveKey(): Promise<void> {
  try {
    await assetProvidersApi.setKey(chosen.value, key.value.trim())
    key.value = ''
    await load()
    ui.notify('Key saved; it is not shown again')
  } catch (failure) {
    ui.fail(failure)
  }
}

async function lookup(): Promise<void> {
  if (!workspace.ready) return

  working.value = true

  try {
    const result = await assetProvidersApi.lookup({ provider: chosen.value, domain: domain.value.trim() })

    ui.notify(`${provider.value?.title}: ${result.names} names, ${result.created} new assets to review`)
    await load()
    emit('done', result.created)
  } catch (failure) {
    ui.fail(failure)
  } finally {
    working.value = false
  }
}
</script>

<template>
  <section class="p-providers" aria-label="Passive lookup" @keydown.esc="emit('cancel')">
    <div class="p-providers__row">
      <PSegmented v-model="chosen" :options="options" label="Provider" />
      <span v-if="provider" class="p-providers__quota">{{ provider.used_today }} of {{ provider.daily_limit }} today</span>
    </div>

    <form v-if="provider?.needs_key && !provider.configured" class="p-providers__row" @submit.prevent="saveKey">
      <input v-model="key" type="password" autocomplete="off" :placeholder="`${provider.title} API key`" :aria-label="`${provider.title} API key`" />
      <PButton type="submit" size="sm" variant="secondary" :disabled="key.trim().length < 8">Save key</PButton>
    </form>

    <form v-else class="p-providers__row" @submit.prevent="lookup">
      <input v-model="domain" type="text" placeholder="example.com" aria-label="Domain to look up" />
      <PButton type="submit" size="sm" variant="accent" :disabled="working || !domain.trim()">{{ working ? 'Asking…' : 'Look up' }}</PButton>
      <PButton size="sm" variant="ghost" @click="emit('cancel')">Close</PButton>
    </form>

    <p class="p-providers__note">Only domains in your scope can be looked up. Results are discovered assets for you to review; a listing in a third-party record is not permission to test.</p>
  </section>
</template>

<style scoped>
.p-providers {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  border-radius: var(--r-3);
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-providers__row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-providers__row input {
  flex: 1;
  height: 30px;
  padding: 0 9px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font: inherit;
  font-size: var(--t-base);
  color: var(--fg);
  outline: none;
}

.p-providers__quota {
  margin-left: auto;
  font: var(--t-sm) var(--font-mono);
  color: var(--fg-faint);
}

.p-providers__note {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-muted);
}
</style>
