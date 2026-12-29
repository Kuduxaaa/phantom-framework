<script setup lang="ts">
/**
 * Settings › Plugins › Trusted publishers: the Ed25519 keys whose
 * signatures mark a package as signed, and whether unsigned packages are
 * refused. Each key shows its fingerprint so it can be compared with the
 * one the publisher announced; right click a key for its actions.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { pluginsApi } from '@/api/resources'
import type { PluginPublisher } from '@/api/pluginTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import type { MenuItem } from '@/utils/menus/types'

const ui = useUiStore()

const publishers = ref<PluginPublisher[] | null>(null)
const requireSigned = ref<boolean>(false)
const name = ref<string>('')
const key = ref<string>('')
const busy = ref<boolean>(false)

const MENU: MenuItem<'remove'>[] = [{ id: 'remove', label: t('settings.plugins.publishers.remove'), icon: 'trash', danger: true }]

async function load(): Promise<void> {
  try {
    const [list, policy] = await Promise.all([pluginsApi.publishers(), pluginsApi.policy()])

    publishers.value = list
    requireSigned.value = policy.require_signed
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)

async function add(): Promise<void> {
  busy.value = true

  try {
    const added = await pluginsApi.addPublisher(name.value.trim(), key.value.trim())

    ui.notify(t('settings.plugins.publishers.added', { name: added.name }))
    name.value = ''
    key.value = ''
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function remove(publisher: PluginPublisher): Promise<void> {
  try {
    await pluginsApi.removePublisher(publisher.id)
    ui.notify(t('settings.plugins.publishers.removed', { name: publisher.name }))
    await load()
  } catch (error) {
    ui.fail(error)
  }
}

async function setRequired(value: boolean): Promise<void> {
  try {
    requireSigned.value = (await pluginsApi.setPolicy(value)).require_signed
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <PSettingsCard icon="shield" :title="t('settings.plugins.publishers.title')" :text="t('settings.plugins.publishers.text')">
    <label class="p-publishers__policy">
      <span>
        <strong>{{ t('settings.plugins.publishers.require') }}</strong>
        <small>{{ t('settings.plugins.publishers.requireHint') }}</small>
      </span>
      <PToggle :model-value="requireSigned" :aria-label="t('settings.plugins.publishers.require')" @update:model-value="setRequired" />
    </label>

    <span v-if="publishers === null" class="phantom-skeleton p-publishers__loading" aria-hidden="true" />

    <p v-else-if="!publishers.length" class="p-publishers__empty">{{ t('settings.plugins.publishers.empty') }}</p>

    <ul v-else class="p-publishers__list" :aria-label="t('settings.plugins.publishers.title')">
      <li v-for="publisher in publishers" :key="publisher.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-publishers__row" tabindex="0" @keydown="onMenuKey">
              <strong>{{ publisher.name }}</strong>
              <code :title="publisher.public_key">{{ publisher.fingerprint }}</code>
              <PButton size="sm" variant="ghost" @click="remove(publisher)">{{ t('settings.plugins.publishers.remove') }}</PButton>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="MENU" :label="publisher.name" @pick="() => remove(publisher)" />
        </ContextMenu>
      </li>
    </ul>

    <form class="p-publishers__form" @submit.prevent="add">
      <PFormField :label="t('settings.plugins.publishers.name')"><PInput v-model="name" placeholder="Acme Security" /></PFormField>
      <PFormField :label="t('settings.plugins.publishers.key')"><PInput v-model="key" /></PFormField>
      <PButton size="sm" type="submit" :disabled="busy || !name.trim() || key.trim().length < 40">{{ t('settings.plugins.publishers.add') }}</PButton>
    </form>
  </PSettingsCard>
</template>

<style scoped>
.p-publishers__policy {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.p-publishers__policy span {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-publishers__policy small,
.p-publishers__empty {
  color: var(--fg-muted);
  font-size: var(--t-sm);
}

.p-publishers__loading {
  display: block;
  height: 36px;
  border-radius: var(--r-2);
}

.p-publishers__list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-publishers__row {
  display: grid;
  grid-template-columns: 1fr auto auto;
  align-items: center;
  gap: 12px;
  padding: 6px 10px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
}

.p-publishers__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-publishers__row code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-publishers__form {
  display: grid;
  grid-template-columns: 1fr 2fr auto;
  align-items: end;
  gap: 8px;
}
</style>
