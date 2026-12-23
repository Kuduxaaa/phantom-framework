<script setup lang="ts">
/**
 * A new webhook: name, URL, the events it carries and the vaults it
 * covers. A receiver on this machine or the local network needs the
 * explicit confirmation the backend asks for; the checkbox is shown when
 * the URL is a loopback or private address.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import { webhooksApi } from '@/api/resources'
import type { WebhookEvent, WebhookFormat, WebhookSecret } from '@/api/webhookTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { looksLocal } from '@/utils/webhooks'

const emit = defineEmits<{ created: [result: WebhookSecret]; cancel: [] }>()

const ui = useUiStore()
const vaultStore = useVaultsStore()
const vaultList = computed(() => vaultStore.items)

const name = ref<string>('')
const url = ref<string>('')
const format = ref<WebhookFormat>('phantom')

const FORMATS: SelectOption[] = [
  { value: 'phantom', label: 'Phantom JSON (signed payload)' },
  { value: 'slack', label: 'Slack incoming webhook' },
  { value: 'teams', label: 'Microsoft Teams incoming webhook' },
  { value: 'discord', label: 'Discord webhook' },
  { value: 'email', label: 'Email through my SMTP server' },
  { value: 'splunk', label: 'Splunk HTTP Event Collector' },
]

const hecToken = ref<string>('')

const recipients = ref<string>('')
const smtpUser = ref<string>('')
const smtpPassword = ref<string>('')
const events = ref<string[]>(['finding.created'])
const everyVault = ref<boolean>(true)
const chosen = ref<number[]>([])
const confirmed = ref<boolean>(false)
const offered = ref<WebhookEvent[]>([])
const busy = ref<boolean>(false)

const local = computed<boolean>(() => looksLocal(url.value.replace(/^smtps?:/, 'https:')))
const recipientList = computed<string[]>(() => recipients.value.split(',').map((item) => item.trim()).filter(Boolean))
const ready = computed<boolean>(() => Boolean(
  name.value.trim() && url.value.trim() && events.value.length && (everyVault.value || chosen.value.length) && (!local.value || confirmed.value)
  && (format.value !== 'email' || recipientList.value.length)
  && (format.value !== 'splunk' || hecToken.value.trim()),
))

onMounted(async () => {
  try {
    offered.value = await webhooksApi.events()
  } catch (error) {
    ui.fail(error)
  }
})

function toggleEvent(value: string): void {
  events.value = events.value.includes(value) ? events.value.filter((item) => item !== value) : [...events.value, value]
}

function toggleVault(value: number): void {
  chosen.value = chosen.value.includes(value) ? chosen.value.filter((item) => item !== value) : [...chosen.value, value]
}

async function submit(): Promise<void> {
  busy.value = true

  try {
    const result = await webhooksApi.create({
      name:            name.value.trim(),
      url:             url.value.trim(),
      format:          format.value,
      ...(format.value === 'splunk' ? { auth_token: hecToken.value.trim() } : {}),
      ...(format.value === 'email' ? { email_to: recipientList.value, smtp_username: smtpUser.value.trim() || null, smtp_password: smtpPassword.value || null } : {}),
      events:          events.value,
      vault_ids:       everyVault.value ? null : chosen.value,
      local_confirmed: local.value && confirmed.value,
    })

    ui.notify(t('settings.webhooks.created'))
    emit('created', result)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-webhook-form" @submit.prevent="submit">
    <PFormField :label="t('settings.webhooks.name')">
      <PInput v-model="name" placeholder="Jira bridge" />
    </PFormField>

    <PFormField :label="t('settings.webhooks.url')" :hint="t('settings.webhooks.urlHint')">
      <PInput v-model="url" placeholder="https://hooks.example.com/phantom" />
    </PFormField>

    <PFormField :label="t('settings.webhooks.format')" :hint="t('settings.webhooks.formatHint')">
      <PSelect :model-value="format" :options="FORMATS" size="sm" @update:model-value="(value) => (format = value as WebhookFormat)" />
    </PFormField>

    <template v-if="format === 'email'">
      <PFormField label="Recipients" hint="Comma separated; up to ten">
        <PInput v-model="recipients" placeholder="security@example.com" />
      </PFormField>
      <PFormField label="SMTP user and password" hint="The URL above is smtps://host:465 or smtp://host:587 (STARTTLS)">
        <div class="p-webhook-form__pair">
          <PInput v-model="smtpUser" placeholder="alerts@example.com" />
          <PInput v-model="smtpPassword" type="password" />
        </div>
      </PFormField>
    </template>

    <PFormField v-if="format === 'splunk'" label="HEC token" hint="The URL above is https://splunk.example.com:8088/services/collector/event">
      <PInput v-model="hecToken" type="password" />
    </PFormField>

    <label v-if="local" class="p-webhook-form__check">
      <input v-model="confirmed" type="checkbox" />
      {{ t('settings.webhooks.local') }}
    </label>

    <fieldset class="p-webhook-form__set">
      <legend>{{ t('settings.webhooks.events') }}</legend>
      <label v-for="event in offered" :key="event.type" class="p-webhook-form__check">
        <input type="checkbox" :checked="events.includes(event.type)" @change="toggleEvent(event.type)" />
        <span><code>{{ event.type }}</code> {{ event.description }}</span>
      </label>
    </fieldset>

    <fieldset class="p-webhook-form__set">
      <legend>{{ t('settings.webhooks.vaults') }}</legend>
      <label class="p-webhook-form__check"><input v-model="everyVault" type="radio" :value="true" /> {{ t('settings.webhooks.allVaults') }}</label>
      <label class="p-webhook-form__check"><input v-model="everyVault" type="radio" :value="false" /> {{ t('settings.webhooks.someVaults') }}</label>
      <div v-if="!everyVault" class="p-webhook-form__vaults">
        <label v-for="vault in vaultList" :key="vault.id" class="p-webhook-form__check">
          <input type="checkbox" :checked="chosen.includes(vault.id)" @change="toggleVault(vault.id)" />
          {{ vault.name }}
        </label>
      </div>
    </fieldset>

    <div class="p-webhook-form__actions">
      <PButton type="button" variant="ghost" @click="emit('cancel')">{{ t('settings.webhooks.cancel') }}</PButton>
      <PButton type="submit" :disabled="!ready || busy">{{ t('settings.webhooks.create') }}</PButton>
    </div>
  </form>
</template>

<style scoped>
.p-webhook-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 16px;
  border-radius: var(--r-3);
  background: var(--surface-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-webhook-form__set {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 0;
  border: 0;
}

.p-webhook-form__set legend {
  margin-bottom: 6px;
  font-size: 12px;
  font-weight: 500;
  color: var(--fg-muted);
}

.p-webhook-form__check {
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--fg);
}

.p-webhook-form__check code {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-muted);
}

.p-webhook-form__vaults {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-left: 22px;
}

.p-webhook-form__pair {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.p-webhook-form__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
