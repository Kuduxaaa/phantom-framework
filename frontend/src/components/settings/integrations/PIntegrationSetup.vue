<script setup lang="ts">
/**
 * Connecting Slack or Linear, or replacing their credentials: what to do
 * on the service's side with the values to copy, which the backend gives
 * (for Slack a ready app manifest), the fields the results
 * go into, the model that answers, and the agreement to what leaves the
 * workstation, without which nothing can be sent. The credentials are
 * checked with the service before they are stored, and are never shown
 * again.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import { integrationsApi } from '@/api/resources'
import type { Integration, IntegrationKind, IntegrationSetup } from '@/api/integrationTypes'
import type { Provider } from '@/api/providerTypes'
import { t } from '@/i18n'
import type { MessageKey } from '@/i18n/keys'
import { useIntegrationsStore } from '@/stores/integrations'
import { useUiStore } from '@/stores/ui'
import { APP_PREFIX, BOT_PREFIX, INTEGRATION_NAMES, secretOk, wrongPrefix } from '@/utils/integrations'
import PIntegrationLeaves from './PIntegrationLeaves.vue'

interface Props {
  kind:       IntegrationKind
  providers:  Provider[]
  replacing?: boolean
  providerId?: number | null
}

const props = withDefaults(defineProps<Props>(), { replacing: false, providerId: null })

const emit = defineEmits<{
  done:   [item: Integration]
  cancel: []
}>()

const ui = useUiStore()
const store = useIntegrationsStore()

const setup = ref<IntegrationSetup | null>(null)
const values = ref<'loading' | 'ready' | 'failed'>('loading')

const botToken = ref<string>('')
const appToken = ref<string>('')
const apiKey = ref<string>('')
const provider = ref<string>(props.providerId === null ? '' : String(props.providerId))
const confirmed = ref<boolean>(false)
const busy = ref<boolean>(false)
const failure = ref<string | null>(null)

const service = computed<string>(() => INTEGRATION_NAMES[props.kind])

const models = computed<SelectOption[]>(() => [
  { value: '', label: t('integrations.setup.modelLater') },
  ...props.providers.map((item) => ({ value: String(item.id), label: item.model ? `${item.display_name} · ${item.model}` : item.display_name })),
])

const ready = computed<boolean>(() => {
  const secrets = props.kind === 'slack' ? secretOk(botToken.value, BOT_PREFIX) && secretOk(appToken.value, APP_PREFIX) : secretOk(apiKey.value)

  return secrets && confirmed.value && !busy.value
})

const title = computed<string>(() => {
  if (props.replacing) {
    return t('integrations.setup.replaceTitle')
  }

  return props.kind === 'slack' ? t('integrations.setup.slackTitle') : t('integrations.setup.linearTitle')
})

/**
 * Read what to create at the service: the manifest, the scopes and where.
 */
async function loadValues(): Promise<void> {
  values.value = 'loading'
  setup.value = await store.setupOf(props.kind)
  values.value = setup.value ? 'ready' : 'failed'
}

onMounted(loadValues)

/**
 * The text of a message before and after its `{link}`.
 */
function around(key: MessageKey): [string, string] {
  const [before = '', after = ''] = t(key, { link: '\u0000' }).split('\u0000')

  return [before, after]
}

/**
 * An address as shown in a step: without its scheme and query.
 */
function host(url: string): string {
  return url.replace(/^https?:\/\//, '').replace(/\?.*$/, '')
}

/**
 * Copy a value the user needs on the service's side.
 */
async function copy(text: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    ui.notify(t('integrations.setup.copied', { what }))
  } catch {
    ui.notify(t('integrations.setup.copyFailed'), 'danger')
  }
}

/**
 * Have the service check the credentials and store them.
 */
async function submit(): Promise<void> {
  if (!ready.value) {
    return
  }

  busy.value = true
  failure.value = null

  const shared = { provider_id: provider.value ? Number(provider.value) : null, confirm_sharing: true }

  try {
    const item = props.kind === 'slack'
      ? await integrationsApi.connectSlack({ bot_token: botToken.value.trim(), app_token: appToken.value.trim(), ...shared })
      : await integrationsApi.connectLinear({ api_key: apiKey.value.trim(), ...shared })

    botToken.value = ''
    appToken.value = ''
    apiKey.value = ''
    ui.notify(props.replacing ? t('integrations.setup.replaced') : t('integrations.setup.connected', { service: service.value }))
    emit('done', item)
  } catch (error) {
    failure.value = error instanceof Error ? error.message : String(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-integration-setup" :aria-label="title" @submit.prevent="submit">
    <header>
      <h3>{{ title }}</h3>
      <p v-if="replacing">{{ t('integrations.setup.replaceText') }}</p>
    </header>

    <section>
      <h4>{{ t('integrations.setup.onTheirSide', { service }) }}</h4>

      <p v-if="values === 'failed'" class="p-integration-setup__note is-err" role="alert">
        {{ t('integrations.setup.valuesFailed') }}
        <button type="button" @click="loadValues">{{ t('integrations.retry') }}</button>
      </p>
      <p v-else-if="!setup" class="p-integration-setup__note" role="status">{{ t('integrations.setup.valuesLoading') }}</p>

      <ol v-else-if="kind === 'slack'" class="p-integration-setup__steps">
        <li>
          {{ around('integrations.setup.slackCreate')[0] }}<a :href="setup.create_url" target="_blank" rel="noopener noreferrer">{{ host(setup.create_url) }}</a>{{ around('integrations.setup.slackCreate')[1] }}
          <template v-if="setup.manifest">
            <span class="p-integration-setup__value">
              <button type="button" @click="copy(setup.manifest, t('integrations.setup.manifest'))">{{ t('integrations.setup.copyManifest') }}</button>
            </span>
            <details class="p-integration-setup__manifest">
              <summary>{{ t('integrations.setup.showManifest') }}</summary>
              <pre>{{ setup.manifest }}</pre>
            </details>
          </template>
          <span v-if="setup.scopes.length" class="p-integration-setup__scopes">
            {{ t('integrations.setup.asksFor') }}
            <code v-for="scope in setup.scopes" :key="scope">{{ scope }}</code>
          </span>
        </li>
        <li>
          {{ t('integrations.setup.slackAppToken') }}
          <span v-if="setup.app_token_scope" class="p-integration-setup__value">
            <code>{{ setup.app_token_scope }}</code>
            <button type="button" @click="copy(setup.app_token_scope, setup.app_token_scope)">{{ t('integrations.setup.copy') }}</button>
          </span>
        </li>
        <li>{{ t('integrations.setup.slackInstall') }}</li>
        <li>{{ t('integrations.setup.slackInvite', { mention: '@Phantom', command: setup.command ?? '' }) }}</li>
      </ol>

      <ol v-else class="p-integration-setup__steps">
        <li>{{ around('integrations.setup.linearKey')[0] }}<a :href="setup.create_url" target="_blank" rel="noopener noreferrer">{{ host(setup.create_url) }}</a>{{ around('integrations.setup.linearKey')[1] }}</li>
        <li>
          {{ t('integrations.setup.linearApp') }}
          <span v-if="setup.scopes.length" class="p-integration-setup__scopes">
            <code v-for="scope in setup.scopes" :key="scope">{{ scope }}</code>
          </span>
        </li>
        <li>{{ t('integrations.setup.linearPoll') }}</li>
      </ol>
    </section>

    <section class="p-integration-setup__fields">
      <h4>{{ t('integrations.setup.here') }}</h4>

      <template v-if="kind === 'slack'">
        <PFormField :label="t('integrations.setup.botToken')" :hint="t('integrations.setup.botTokenHint')" :problem="wrongPrefix(botToken, BOT_PREFIX) ? t('integrations.setup.prefix', { prefix: BOT_PREFIX }) : undefined">
          <PInput v-model="botToken" type="password" mono :disabled="busy" />
        </PFormField>
        <PFormField :label="t('integrations.setup.appToken')" :hint="t('integrations.setup.appTokenHint')" :problem="wrongPrefix(appToken, APP_PREFIX) ? t('integrations.setup.prefix', { prefix: APP_PREFIX }) : undefined">
          <PInput v-model="appToken" type="password" mono :disabled="busy" />
        </PFormField>
      </template>

      <PFormField v-else :label="t('integrations.setup.apiKey')" :hint="t('integrations.setup.apiKeyHint')">
        <PInput v-model="apiKey" type="password" mono :disabled="busy" />
      </PFormField>

      <p class="p-integration-setup__note">{{ t('integrations.setup.writeOnly') }}</p>

      <PFormField v-if="!replacing" :label="t('integrations.setup.model')">
        <PSelect v-model="provider" :options="models" size="sm" :disabled="busy || !providers.length" />
      </PFormField>
      <p v-if="!replacing && !providers.length" class="p-integration-setup__note">
        {{ t('integrations.setup.noModels') }}
        <RouterLink :to="{ path: '/settings', query: { section: 'ai' } }">{{ t('integrations.setup.openModels') }}</RouterLink>
      </p>
    </section>

    <PIntegrationLeaves :kind="kind" />

    <label class="p-integration-setup__confirm">
      <input v-model="confirmed" type="checkbox" :disabled="busy" />
      <span>{{ kind === 'slack' ? t('integrations.setup.confirmSlack') : t('integrations.setup.confirmLinear') }}</span>
    </label>

    <p v-if="failure" class="p-integration-setup__failure" role="alert">{{ failure }}</p>

    <div class="p-integration-setup__actions">
      <PButton type="button" variant="ghost" :disabled="busy" @click="emit('cancel')">{{ t('integrations.cancel') }}</PButton>
      <PButton type="submit" variant="primary" :disabled="!ready">{{ replacing ? t('integrations.setup.submitReplace') : t('integrations.setup.submit') }}</PButton>
    </div>
  </form>
</template>

<style scoped>
.p-integration-setup {
  display: flex;
  flex-direction: column;
  gap: 18px;
  padding: 16px;
  border-radius: var(--r-3);
  background: var(--fill-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-integration-setup h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-integration-setup header p {
  margin: 4px 0 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-integration-setup h4 {
  margin: 0 0 8px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-integration-setup__steps {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0 0 0 18px;
  list-style: decimal;
  font-size: 13px;
  line-height: 1.55;
  color: var(--fg-muted);
}

.p-integration-setup__steps a,
.p-integration-setup__note a {
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-integration-setup__value {
  display: flex;
  align-items: center;
  gap: 8px;
  width: fit-content;
  max-width: 100%;
  margin-top: 6px;
  padding: 4px;
  border-radius: var(--r-2);
  background: var(--field);
  box-shadow: inset 0 0 0 1px var(--field-line);
}

.p-integration-setup__value code {
  font-family: var(--font-mono);
  padding-left: 6px;
  font-size: 12px;
  color: var(--fg);
  overflow-wrap: anywhere;
}

.p-integration-setup__value button {
  padding: 2px 8px;
  border-radius: var(--r-1);
  font-size: 12px;
  color: var(--fg-subtle);
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-integration-setup__value button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-integration-setup__manifest {
  margin-top: 6px;
}

.p-integration-setup__manifest summary {
  width: fit-content;
  font-size: 12.5px;
  color: var(--fg-subtle);
  cursor: pointer;
}

.p-integration-setup__manifest pre {
  max-height: 240px;
  margin: 6px 0 0;
  padding: 10px 12px;
  overflow: auto;
  border-radius: var(--r-2);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  color: var(--fg);
  background: var(--field);
  box-shadow: inset 0 0 0 1px var(--field-line);
}

.p-integration-setup__scopes {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 6px;
  margin-top: 6px;
  font-size: 12.5px;
  color: var(--fg-subtle);
}

.p-integration-setup__scopes code {
  padding: 1px 6px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg);
  background: var(--field);
}

.p-integration-setup__note.is-err {
  color: var(--err);
}

.p-integration-setup__note button {
  margin-left: 4px;
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-integration-setup__fields {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-integration-setup__fields h4 {
  margin: 0;
}

.p-integration-setup__note {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-integration-setup__confirm {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg);
}

.p-integration-setup__confirm input {
  flex-shrink: 0;
  margin-top: 3px;
}

.p-integration-setup__failure {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--err);
}

.p-integration-setup__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
