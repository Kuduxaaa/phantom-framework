<script setup lang="ts">
/**
 * The vault's scope as typed entries, editable in place: inclusions and
 * exclusions with their kind, bounty eligibility, dates and the program's
 * wording. Every change is saved on the backend at once, which recomputes
 * the scope in effect (exclusions win; URL entries cover only their path;
 * app and other entries authorise no traffic) and bumps the policy
 * version. The switch turns the whole scope on or off: off, the rules
 * are kept and nothing is refused; on, only what they list may be
 * tested, so an empty one refuses everything. Follows changes made
 * elsewhere live.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PScopeList from './PScopeList.vue'
import { realtime } from '@/api/realtime'
import { scopeApi } from '@/api/resources'
import type { ScopeEntry, ScopeEntryInput } from '@/api/types'
import type { Vault } from '@/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

interface Props {
  vault: Vault
}

const props = defineProps<Props>()

const ui = useUiStore()
const vaults = useVaultsStore()

const entries = ref<ScopeEntry[]>([])
const saving = ref<boolean>(false)

const included = computed<ScopeEntry[]>(() => entries.value.filter((entry) => entry.effect === 'include'))
const excluded = computed<ScopeEntry[]>(() => entries.value.filter((entry) => entry.effect === 'exclude'))

async function load(): Promise<void> {
  entries.value = await scopeApi.list(props.vault.id).catch((error) => {
    ui.fail(error)

    return entries.value
  })
}

async function saved(work: () => Promise<unknown>, message: string): Promise<void> {
  saving.value = true

  try {
    await work()
    ui.notify(message)
    await Promise.all([load(), vaults.load()])
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

function add(entry: ScopeEntryInput): void {
  void saved(() => scopeApi.add(props.vault.id, entry), entry.effect === 'include' ? t('vaults.scope.added', { value: entry.value }) : t('vaults.scope.excluded', { value: entry.value }))
}

function change(entry: ScopeEntry, changes: Partial<ScopeEntryInput>): void {
  void saved(() => scopeApi.update(props.vault.id, entry.id, changes), t('vaults.scope.changed', { value: entry.value }))
}

function remove(entry: ScopeEntry): void {
  void saved(() => scopeApi.remove(props.vault.id, entry.id), t('vaults.scope.removed', { value: entry.value }))
}

const state = computed<'off' | 'empty' | 'on'>(() => (!props.vault.scope_enabled ? 'off' : included.value.some((entry) => entry.in_effect && entry.kind !== 'app' && entry.kind !== 'other') ? 'on' : 'empty'))

function toggle(enabled: boolean): void {
  void saved(() => vaults.update(props.vault.id, { scope_enabled: enabled }), t(enabled ? 'vaults.scope.turnedOn' : 'vaults.scope.turnedOff'))
}

const stops = [
  realtime.on('vault.updated', (message) => {
    if (message.data?.id === props.vault.id && !saving.value) {
      void load()
    }
  }),
  realtime.on('scope.expired', (message) => {
    if (message.data?.vault_id === props.vault.id) {
      void load()
    }
  }),
]

watch(() => props.vault.id, () => void load(), { immediate: true })

onBeforeUnmount(() => stops.forEach((stop) => stop()))
</script>

<template>
  <section class="p-vault-scope">
    <header>
      <div>
        <h2>{{ t('vaults.scope.title') }}</h2>
        <p :class="{ 'is-empty': state === 'empty' }">{{ t(`vaults.scope.state.${state}`) }}</p>
      </div>
      <PToggle :model-value="vault.scope_enabled" :disabled="saving" :aria-label="t('vaults.scope.switch')" @update:model-value="toggle" />
    </header>

    <div class="p-vault-scope__lists" :class="{ 'is-off': state === 'off' }">
      <PScopeList
        :title="t('vaults.scope.inScope')"
        tone="in"
        :entries="included"
        placeholder="*.example.com"
        :busy="saving"
        @add="add"
        @change="change"
        @remove="remove"
      />

      <PScopeList
        :title="t('vaults.scope.outOfScope')"
        tone="out"
        :entries="excluded"
        placeholder="admin.example.com"
        :busy="saving"
        @add="add"
        @change="change"
        @remove="remove"
      />
    </div>
  </section>
</template>

<style scoped>
.p-vault-scope header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}

.p-vault-scope h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-vault-scope header p {
  margin: 3px 0 0;
  max-width: 56ch;
  font-size: 13px;
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-vault-scope header p.is-empty {
  color: var(--warn);
}

.p-vault-scope__lists.is-off {
  opacity: 0.6;
}

.p-vault-scope__lists.is-off:focus-within,
.p-vault-scope__lists.is-off:hover {
  opacity: 1;
}

.p-vault-scope__lists {
  display: flex;
  flex-direction: column;
  gap: 20px;
}
</style>
