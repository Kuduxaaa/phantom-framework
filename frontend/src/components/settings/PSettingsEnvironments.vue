<script setup lang="ts">
/**
 * Settings › Execution environments: approve scan workers that run in
 * other networks, for chosen vaults and networks. A new or rotated
 * token is shown once with the command that starts the worker. Each
 * environment shows its token prefix, networks, vaults, last report and
 * queued or running scans; right click for its actions.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFilterChip from '@/components/atoms/PFilterChip.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { environmentsApi } from '@/api/resources'
import type { ExecutionEnvironment } from '@/api/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { onMenuKey } from '@/utils/menuKey'
import type { MenuItem } from '@/utils/menus/types'
import { fmtRel } from '@/utils/time'

type Action = 'edit' | 'toggle' | 'rotate' | 'remove'

const ui = useUiStore()
const vaults = useVaultsStore()

const items = ref<ExecutionEnvironment[] | null>(null)
const editing = ref<ExecutionEnvironment | 'new' | null>(null)
const name = ref<string>('')
const networks = ref<string>('')
const chosen = ref<number[]>([])
const busy = ref<boolean>(false)
const secret = ref<{ name: string; token: string } | null>(null)

const vaultList = computed(() => vaults.items)
const ready = computed<boolean>(() => Boolean(name.value.trim() && networks.value.trim() && chosen.value.length))
const command = computed<string>(() => `PHANTOM_WORKER_TOKEN=${secret.value?.token ?? ''} python -m scripts.scan_worker --server ${window.location.origin}`)

function menu(item: ExecutionEnvironment): MenuItem<Action>[] {
  return [
    { id: 'edit', label: t('settings.environments.edit'), icon: 'settings' },
    { id: 'toggle', label: item.enabled ? t('settings.environments.disable') : t('settings.environments.enable'), icon: item.enabled ? 'pause' : 'play' },
    { id: 'rotate', label: t('settings.environments.rotate'), icon: 'refresh' },
    { id: 'remove', label: t('settings.environments.remove'), icon: 'trash', danger: true },
  ]
}

async function load(): Promise<void> {
  try {
    items.value = await environmentsApi.list()
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)

function open(item: ExecutionEnvironment | 'new'): void {
  editing.value = item
  name.value = item === 'new' ? '' : item.name
  networks.value = item === 'new' ? '' : item.networks.join('\n')
  chosen.value = item === 'new' ? (vaults.activeId !== null ? [vaults.activeId] : []) : [...item.vault_ids]
}

function pick(vaultId: number): void {
  chosen.value = chosen.value.includes(vaultId) ? chosen.value.filter((id) => id !== vaultId) : [...chosen.value, vaultId]
}

/**
 * Save the form: a new environment shows its token once.
 */
async function save(): Promise<void> {
  busy.value = true

  const input = { name: name.value.trim(), vault_ids: chosen.value, networks: networks.value.split(/[\s,]+/).filter(Boolean) }

  try {
    if (editing.value === 'new') {
      const made = await environmentsApi.create(input)

      secret.value = { name: made.environment.name, token: made.token }
    } else if (editing.value) {
      await environmentsApi.update(editing.value.id, input)
    }

    editing.value = null
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function act(action: Action, item: ExecutionEnvironment): Promise<void> {
  if (action === 'edit') {
    open(item)

    return
  }

  try {
    if (action === 'toggle') await environmentsApi.update(item.id, { enabled: !item.enabled })
    else if (action === 'rotate') {
      const rotated = await environmentsApi.rotate(item.id)

      secret.value = { name: rotated.environment.name, token: rotated.token }
    } else {
      await environmentsApi.remove(item.id)
      ui.notify(t('settings.environments.removed', { name: item.name }))
    }

    await load()
  } catch (error) {
    ui.fail(error)
  }
}

async function copy(): Promise<void> {
  await navigator.clipboard.writeText(command.value)
  ui.notify(t('settings.environments.copied'))
}

function vaultName(id: number): string {
  return vaultList.value.find((vault) => vault.id === id)?.name ?? `#${id}`
}
</script>

<template>
  <PSettingsCard icon="scan">
    <div v-if="secret" class="p-envs__secret" role="status">
      <strong>{{ t('settings.environments.tokenOnce', { name: secret.name }) }}</strong>
      <code>{{ command }}</code>
      <div class="p-envs__actions">
        <PButton size="sm" @click="copy">{{ t('settings.environments.copy') }}</PButton>
        <PButton size="sm" variant="ghost" @click="secret = null">{{ t('settings.environments.done') }}</PButton>
      </div>
    </div>

    <form v-if="editing" class="p-envs__form" @submit.prevent="save">
      <PFormField :label="t('settings.environments.name')"><PInput v-model="name" placeholder="Client lab segment" /></PFormField>
      <PFormField :label="t('settings.environments.networks')" :hint="t('settings.environments.networksHint')">
        <PTextarea v-model="networks" :rows="3" mono placeholder="10.20.0.0/16" />
      </PFormField>
      <PFormField :label="t('settings.environments.vaults')">
        <div class="p-envs__chips">
          <PFilterChip v-for="vault in vaultList" :key="vault.id" :active="chosen.includes(vault.id)" @click="pick(vault.id)">{{ vault.name }}</PFilterChip>
        </div>
      </PFormField>
      <div class="p-envs__actions">
        <PButton size="sm" type="submit" :disabled="busy || !ready">{{ editing === 'new' ? t('settings.environments.approve') : t('settings.environments.save') }}</PButton>
        <PButton size="sm" variant="ghost" @click="editing = null">{{ t('settings.environments.cancel') }}</PButton>
      </div>
    </form>

    <div v-else class="p-envs__bar">
      <PButton size="sm" @click="open('new')">{{ t('settings.environments.add') }}</PButton>
    </div>

    <span v-if="items === null" class="phantom-skeleton p-envs__loading" aria-hidden="true" />

    <p v-else-if="!items.length" class="p-envs__empty">{{ t('settings.environments.empty') }}</p>

    <ul v-else class="p-envs__list" :aria-label="t('settings.environments.title')">
      <li v-for="item in items" :key="item.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <article class="p-envs__row" tabindex="0" :data-enabled="item.enabled" @keydown="onMenuKey">
              <header>
                <strong>{{ item.name }}</strong>
                <code>{{ item.token_prefix }}…</code>
                <span class="p-envs__state">{{ item.enabled ? t('settings.environments.on') : t('settings.environments.off') }}</span>
              </header>
              <p>{{ item.networks.join(', ') }} · {{ item.vault_ids.map(vaultName).join(', ') }}</p>
              <p class="p-envs__meta">
                {{ item.last_seen_at ? t('settings.environments.seen', { when: fmtRel(new Date(item.last_seen_at)) }) : t('settings.environments.never') }}
                · {{ t('settings.environments.work', { queued: item.queued, running: item.running }) }}
              </p>
            </article>
          </ContextMenuTrigger>
          <PObjectMenu :items="menu(item)" :label="item.name" @pick="(action: Action) => act(action, item)" />
        </ContextMenu>
      </li>
    </ul>
  </PSettingsCard>
</template>

<style scoped>
.p-envs__bar,
.p-envs__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.p-envs__secret {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border: 1px solid var(--line-strong);
  border-radius: var(--r-2);
  background: var(--surface-2);
}

.p-envs__secret code {
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  white-space: nowrap;
}

.p-envs__form {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-envs__chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.p-envs__loading {
  display: block;
  height: 48px;
  border-radius: var(--r-2);
}

.p-envs__empty,
.p-envs__row p {
  margin: 0;
  color: var(--fg-muted);
  font-size: 12px;
}

.p-envs__list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-envs__row {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
}

.p-envs__row[data-enabled='false'] {
  opacity: 0.6;
}

.p-envs__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-envs__row header {
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-envs__row header code {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--fg-faint);
}

.p-envs__state {
  margin-left: auto;
  color: var(--fg-muted);
  font-size: 12px;
}

.p-envs__meta {
  color: var(--fg-faint);
}
</style>
