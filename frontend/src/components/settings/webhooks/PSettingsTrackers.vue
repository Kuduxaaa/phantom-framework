<script setup lang="ts">
/**
 * Settings › Integrations › Issue trackers: the GitHub, GitLab, Jira and
 * Linear projects findings can become tickets in, the form to add one
 * (its token is encrypted and never shown again), and delete. Every
 * tracker has the same action on right click.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { pluginsApi, trackersApi } from '@/api/resources'
import type { Tracker, TrackerKind } from '@/api/trackerTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import { grouped } from '@/utils/menus/types'
import { PROJECT_HINTS, TRACKER_NAMES, needsSite } from '@/utils/trackers'
import { looksLocal } from '@/utils/webhooks'

const ui = useUiStore()

const trackers = ref<Tracker[] | null>(null)
const adding = ref<boolean>(false)
const busy = ref<boolean>(false)

const kind = ref<TrackerKind>('github')
const name = ref<string>('')
const baseUrl = ref<string>('')
const project = ref<string>('')
const account = ref<string>('')
const testType = ref<string>('')
const adapter = ref<string>('')
const adapters = ref<SelectOption[]>([])

/**
 * Service adapters of enabled plugins, as tracker choices.
 */
async function loadAdapters(): Promise<void> {
  try {
    adapters.value = (await pluginsApi.contributions('service_adapter')).map((item) => ({ value: `${item.plugin}/${item.id}`, label: `${item.plugin_name} · ${item.label}` }))
  } catch {
    adapters.value = []
  }
}
const labels = ref<string>('')
const token = ref<string>('')
const confirmed = ref<boolean>(false)

const KINDS: SelectOption[] = (Object.keys(TRACKER_NAMES) as TrackerKind[]).map((value) => ({ value, label: TRACKER_NAMES[value] }))

const local = computed<boolean>(() => looksLocal(baseUrl.value))
const ready = computed<boolean>(() => Boolean(name.value.trim() && project.value.trim() && token.value.length >= 8 && (kind.value !== 'jira' || (baseUrl.value.trim() && account.value.trim())) && (kind.value !== 'plugin' || Boolean(adapter.value && baseUrl.value.trim())) && (kind.value !== 'defectdojo' || (baseUrl.value.trim() && /^\d+$/.test(project.value.trim()) && /^\d+$/.test(testType.value.trim()))) && (!local.value || confirmed.value)))

async function load(): Promise<void> {
  try {
    trackers.value = await trackersApi.list()
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(() => {
  void load()
  void loadAdapters()
})

async function submit(): Promise<void> {
  busy.value = true

  try {
    await trackersApi.create({
      name:            name.value.trim(),
      kind:            kind.value,
      base_url:        baseUrl.value.trim() || null,
      project:         project.value.trim(),
      account:         account.value.trim() || null,
      issue_type:      kind.value === 'defectdojo' ? testType.value.trim() : null,
      adapter:         kind.value === 'plugin' ? adapter.value : null,
      labels:          labels.value.split(',').map((item) => item.trim()).filter(Boolean),
      token:           token.value,
      local_confirmed: local.value && confirmed.value,
    })

    ui.notify(t('settings.trackers.added', { name: name.value.trim() }))
    adding.value = false
    token.value = ''
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function remove(item: Tracker): Promise<void> {
  try {
    await trackersApi.remove(item.id)
    ui.notify(t('settings.trackers.removed', { name: item.name }))
    await load()
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <PSettingsCard icon="bug" :title="t('settings.trackers.title')" :text="t('settings.trackers.text')">
    <form v-if="adding" class="p-trackers__form" @submit.prevent="submit">
      <div class="p-trackers__row">
        <PFormField :label="t('settings.trackers.service')"><PSelect :model-value="kind" :options="KINDS" size="sm" @update:model-value="(value) => (kind = value as TrackerKind)" /></PFormField>
        <PFormField :label="t('settings.trackers.name')"><PInput v-model="name" placeholder="Web team" /></PFormField>
      </div>
      <PFormField v-if="kind === 'plugin'" :label="t('settings.trackers.adapter')" :hint="adapters.length ? t('settings.trackers.adapterHint') : t('settings.trackers.noAdapters')">
        <PSelect :model-value="adapter" :options="adapters" size="sm" @update:model-value="(value) => (adapter = String(value))" />
      </PFormField>
      <PFormField :label="t('settings.trackers.project')" :hint="PROJECT_HINTS[kind]"><PInput v-model="project" /></PFormField>
      <PFormField :label="needsSite(kind) ? t('settings.trackers.site') : t('settings.trackers.address')" :hint="kind === 'jira' ? t('settings.trackers.siteHint') : kind === 'defectdojo' ? t('settings.trackers.dojoHint') : t('settings.trackers.addressHint')">
        <PInput v-model="baseUrl" />
      </PFormField>
      <label v-if="local" class="p-trackers__check"><input v-model="confirmed" type="checkbox" /> {{ t('settings.trackers.local') }}</label>
      <PFormField v-if="kind === 'jira'" :label="t('settings.trackers.account')"><PInput v-model="account" /></PFormField>
      <PFormField v-if="kind === 'defectdojo'" :label="t('settings.trackers.testType')" :hint="t('settings.trackers.testTypeHint')"><PInput v-model="testType" /></PFormField>
      <div class="p-trackers__row">
        <PFormField :label="t('settings.trackers.token')"><PInput v-model="token" type="password" /></PFormField>
        <PFormField :label="t('settings.trackers.labels')" :hint="t('settings.trackers.labelsHint')"><PInput v-model="labels" placeholder="security" /></PFormField>
      </div>
      <div class="p-trackers__actions">
        <PButton type="button" size="sm" variant="ghost" @click="adding = false">{{ t('settings.trackers.cancel') }}</PButton>
        <PButton type="submit" size="sm" :disabled="!ready || busy">{{ t('settings.trackers.add') }}</PButton>
      </div>
    </form>
    <div v-else class="p-trackers__bar">
      <PButton size="sm" @click="adding = true"><PIcon name="plus" :size="13" />{{ t('settings.trackers.add') }}</PButton>
    </div>

    <span v-if="trackers === null" class="phantom-skeleton p-trackers__loading" aria-hidden="true" />
    <p v-else-if="!trackers.length && !adding" class="p-trackers__empty">{{ t('settings.trackers.empty') }}</p>
    <ul v-else class="p-trackers__list" :aria-label="t('settings.trackers.title')">
      <li v-for="item in trackers" :key="item.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-trackers__item" tabindex="0" @keydown="onMenuKey">
              <strong>{{ item.name }}</strong>
              <span>{{ TRACKER_NAMES[item.kind] }} · {{ item.project }} · token …{{ item.token_hint }}</span>
              <PButton size="sm" variant="ghost" @click="remove(item)">{{ t('settings.trackers.remove') }}</PButton>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="grouped([{ id: 'remove', label: t('settings.trackers.remove'), icon: 'trash', danger: true }])" :label="item.name" @pick="() => remove(item)" />
        </ContextMenu>
      </li>
    </ul>
  </PSettingsCard>
</template>

<style scoped>
.p-trackers__bar,
.p-trackers__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.p-trackers__form {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-trackers__row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.p-trackers__check {
  display: flex;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-trackers__loading {
  height: 60px;
  border-radius: var(--r-3);
}

.p-trackers__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-trackers__list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-trackers__item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
}

.p-trackers__item:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-trackers__item strong {
  font-weight: 500;
  color: var(--fg);
}

.p-trackers__item span {
  flex: 1;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}
</style>
