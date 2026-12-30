<script setup lang="ts">
/**
 * Slack or Linear in Settings. Not connected, it is one line with
 * Connect; the guided setup opens in place. Connected, it says honestly
 * where it stands: as which workspace, what it still needs before it
 * answers anyone, what is wrong in the service's own words, when the
 * credentials were set (never the credentials) and when it was last
 * asked. Rejected credentials and a missing permission are states of
 * their own, each with the one thing that settles it; other errors pass
 * by themselves or after a test. Below that: turn it off and on, the
 * model that answers, the channels or teams it may answer in, for Linear
 * the team new issues go to, the address its answers link to, a
 * connection test, replacing the credentials and disconnecting.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PFold from '@/components/molecules/PFold.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { integrationsApi } from '@/api/resources'
import type { Integration, IntegrationTest, IntegrationUpdate } from '@/api/integrationTypes'
import type { Provider } from '@/api/providerTypes'
import { t } from '@/i18n'
import { useIntegrationsStore } from '@/stores/integrations'
import { useUiStore } from '@/stores/ui'
import { INTEGRATION_NAMES, errorAdvice, nextStep, stateLabel, stateTone } from '@/utils/integrations'
import { fmtRel } from '@/utils/time'
import PIntegrationLeaves from './PIntegrationLeaves.vue'
import PIntegrationPlaces from './PIntegrationPlaces.vue'
import PIntegrationQuestions from './PIntegrationQuestions.vue'
import PIntegrationSetup from './PIntegrationSetup.vue'

type Mode = 'idle' | 'setup' | 'places' | 'disconnect'

interface Props {
  item:      Integration
  providers: Provider[]
}

const props = defineProps<Props>()

const ui = useUiStore()
const store = useIntegrationsStore()

const mode = ref<Mode>('idle')
const busy = ref<boolean>(false)
const testing = ref<boolean>(false)
const tested = ref<IntegrationTest | null>(null)
const links = ref<string>(props.item.link_base_url ?? '')

const kind = computed(() => props.item.kind)
const service = computed<string>(() => INTEGRATION_NAMES[props.item.kind])
const connected = computed<boolean>(() => props.item.connected === true)
const places = computed(() => props.item.places ?? [])
const next = computed(() => nextStep(props.item))

const models = computed<SelectOption[]>(() => [
  ...(props.item.provider_id == null ? [{ value: '', label: t('integrations.status.noModel') }] : []),
  ...props.providers.map((provider) => ({ value: String(provider.id), label: provider.model ? `${provider.display_name} · ${provider.model}` : provider.display_name })),
])

const teams = computed<SelectOption[]>(() => [
  ...(props.item.default_place_id == null ? [{ value: '', label: t('integrations.status.noDefault') }] : []),
  ...places.value.map((place) => ({ value: place.id, label: place.name })),
])

const scopes = computed<string>(() => (props.item.error_code === 'missing_scope' ? (store.setups[props.item.kind]?.scopes ?? []).join(', ') : ''))

const credentials = computed<string>(() => {
  const ago = props.item.connected_at ? fmtRel(new Date(props.item.connected_at)) : ''

  if (!props.item.token_hint) {
    return t('integrations.status.setNoHint', { ago })
  }

  return t(kind.value === 'slack' ? 'integrations.status.slackSet' : 'integrations.status.linearSet', { ago, hint: `…${props.item.token_hint}` })
})

watch(() => props.item.link_base_url, (value) => {
  links.value = value ?? ''
})

watch(() => props.item.error_code, (code) => {
  if (code === 'missing_scope') {
    void store.setupOf(props.item.kind)
  }
}, { immediate: true })

/**
 * Keep what a change returned and close whatever was open.
 */
function settled(item: Integration): void {
  store.put(item)
  mode.value = 'idle'
  tested.value = null
}

/**
 * Change one setting and say so.
 */
async function change(input: IntegrationUpdate, said: string): Promise<void> {
  busy.value = true

  try {
    store.put(await integrationsApi.update(kind.value, input))
    ui.notify(said)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function setPaused(on: boolean): void {
  void change({ paused: !on }, on ? t('integrations.status.resumed') : t('integrations.status.pausedNow'))
}

function setDefault(value: string): void {
  if (value) {
    void change({ default_place_id: value }, t('integrations.status.saved'))
  }
}

function setModel(value: string): void {
  if (value) {
    void change({ provider_id: Number(value) }, t('integrations.status.saved'))
  }
}

async function test(): Promise<void> {
  testing.value = true
  tested.value = null

  try {
    tested.value = await integrationsApi.test(kind.value)
  } catch (error) {
    tested.value = { ok: false, message: error instanceof Error ? error.message : String(error) }
  } finally {
    testing.value = false
  }
}

async function disconnect(): Promise<void> {
  busy.value = true

  try {
    await integrationsApi.disconnect(kind.value)
    ui.notify(t('integrations.status.disconnected', { service: service.value }))
    mode.value = 'idle'
    await store.load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <article class="p-integration" :data-kind="kind" :aria-label="service">
    <header class="p-integration__head">
      <div>
        <h3>{{ service }}</h3>
        <p>{{ kind === 'slack' ? t('integrations.slack.lead') : t('integrations.linear.lead') }}</p>
      </div>

      <span v-if="connected" class="p-integration__state" :data-tone="stateTone(item.state)">
        <i aria-hidden="true" />{{ t(stateLabel(item)) }}
      </span>
      <PButton v-else-if="mode === 'idle'" variant="secondary" @click="mode = 'setup'">{{ t('integrations.connect') }}</PButton>
    </header>

    <PIntegrationSetup
      v-if="mode === 'setup'"
      :kind="kind"
      :providers="providers"
      :replacing="connected"
      :provider-id="item.provider_id ?? null"
      @done="settled"
      @cancel="mode = 'idle'"
    />

    <template v-if="connected && mode !== 'setup'">
      <div v-if="item.state === 'error'" class="p-integration__problem" role="alert">
        <strong>{{ item.error ?? t('integrations.state.error') }}</strong>
        <span>{{ t(errorAdvice(item.error_code)) }}</span>
        <span v-if="scopes">{{ t('integrations.errors.scopeNeeds', { scopes }) }}</span>
        <PButton v-if="item.error_code === 'token_rejected'" variant="secondary" :disabled="busy" @click="mode = 'setup'">{{ t('integrations.setup.replaceTitle') }}</PButton>
      </div>
      <p v-else-if="next" class="p-integration__next" role="status">{{ t(next) }}</p>

      <dl class="p-integration__facts">
        <div>
          <dt>{{ t('integrations.status.account') }}</dt>
          <dd>{{ item.account ?? '—' }}</dd>
        </div>
        <div v-if="item.acts_as">
          <dt>{{ t('integrations.status.actsAs') }}</dt>
          <dd>{{ item.acts_as }}</dd>
        </div>
        <div>
          <dt>{{ t('integrations.status.credentials') }}</dt>
          <dd>
            <span>{{ credentials }}</span>
            <PButton variant="ghost" :disabled="busy" @click="mode = 'setup'">{{ t('integrations.status.replace') }}</PButton>
          </dd>
        </div>
        <div>
          <dt>{{ t('integrations.status.lastQuestion') }}</dt>
          <dd>
            <time v-if="item.last_question_at" :datetime="item.last_question_at" :title="new Date(item.last_question_at).toLocaleString()">{{ fmtRel(new Date(item.last_question_at)) }}</time>
            <span v-else class="is-quiet">{{ t('integrations.status.never') }}</span>
          </dd>
        </div>
        <div>
          <dt :id="`p-integration-on-${kind}`">{{ t('integrations.status.answering') }}</dt>
          <dd>
            <PToggle :model-value="!item.paused" :disabled="busy" :aria-labelledby="`p-integration-on-${kind}`" @update:model-value="setPaused" />
            <span class="is-quiet">{{ item.paused ? t('integrations.status.off') : t('integrations.status.on') }}</span>
          </dd>
        </div>
        <div>
          <dt>{{ t('integrations.status.model') }}</dt>
          <dd>
            <PSelect v-if="providers.length" :model-value="item.provider_id == null ? '' : String(item.provider_id)" :options="models" size="sm" :disabled="busy" :label="t('integrations.status.model')" @update:model-value="setModel" />
            <template v-else>
              <span class="is-quiet">{{ t('integrations.status.noModel') }}</span>
              <RouterLink class="p-integration__link" :to="{ path: '/settings', query: { section: 'ai' } }">{{ t('integrations.setup.openModels') }}</RouterLink>
            </template>
          </dd>
        </div>
        <div>
          <dt>{{ kind === 'slack' ? t('integrations.places.slackTitle') : t('integrations.places.linearTitle') }}</dt>
          <dd>
            <span v-if="places.length" class="p-integration__places">{{ places.map((place) => (kind === 'slack' ? `#${place.name}` : place.name)).join(', ') }}</span>
            <span v-else class="is-quiet">{{ kind === 'slack' ? t('integrations.places.slackNone') : t('integrations.places.linearNone') }}</span>
            <PButton v-if="mode !== 'places'" variant="ghost" :disabled="busy" @click="mode = 'places'">{{ places.length ? t('integrations.places.change') : t('integrations.places.choose') }}</PButton>
          </dd>
        </div>
        <div v-if="kind === 'linear' && places.length">
          <dt>{{ t('integrations.status.defaultTeam') }}</dt>
          <dd>
            <PSelect :model-value="item.default_place_id ?? ''" :options="teams" size="sm" :disabled="busy" :label="t('integrations.status.defaultTeam')" @update:model-value="setDefault" />
            <span class="is-quiet">{{ t('integrations.status.defaultHint') }}</span>
          </dd>
        </div>
      </dl>

      <PIntegrationPlaces v-if="mode === 'places'" :kind="kind" :allowed="places" :default-id="item.default_place_id ?? null" @saved="settled" @cancel="mode = 'idle'" />

      <form class="p-integration__links" @submit.prevent="change({ link_base_url: links.trim() }, t('integrations.status.saved'))">
        <label :for="`p-integration-links-${kind}`">{{ t('integrations.status.links') }}</label>
        <div>
          <PInput :id="`p-integration-links-${kind}`" v-model="links" type="url" size="sm" placeholder="https://phantom.example.internal" :disabled="busy" />
          <PButton type="submit" variant="ghost" :disabled="busy || links.trim() === (item.link_base_url ?? '')">{{ t('integrations.status.save') }}</PButton>
        </div>
        <small>{{ t('integrations.status.linksHint') }}</small>
      </form>

      <PRowConfirm
        v-if="mode === 'disconnect'"
        :message="t('integrations.status.disconnectAsk', { service })"
        :action="t('integrations.status.disconnect')"
        :busy="busy"
        @keep="mode = 'idle'"
        @confirm="disconnect"
      />
      <div v-else class="p-integration__actions">
        <PButton variant="secondary" :disabled="testing" @click="test">{{ testing ? t('integrations.status.testing') : t('integrations.status.test') }}</PButton>
        <span v-if="tested" class="p-integration__tested" :class="{ 'is-ok': tested.ok }" role="status">{{ t(tested.ok ? 'integrations.status.testOk' : 'integrations.status.testFailed', { message: tested.message }) }}</span>
        <PButton class="p-integration__disconnect" variant="ghost" :disabled="busy" @click="mode = 'disconnect'">{{ t('integrations.status.disconnect') }}</PButton>
      </div>

      <PIntegrationLeaves :kind="kind" />

      <PFold :title="t('integrations.questions.title')" :note="t('integrations.questions.note')">
        <PIntegrationQuestions :kind="kind" />
      </PFold>
    </template>
  </article>
</template>

<style scoped>
.p-integration {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 14px 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-integration__head {
  display: flex;
  align-items: center;
  gap: 12px;
}

.p-integration__head > div {
  flex: 1;
  min-width: 0;
}

.p-integration__head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-integration__head p {
  margin: 2px 0 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-integration__state {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-integration__state i {
  width: 6px;
  height: 6px;
  border-radius: var(--r-full);
  background: var(--fg-faint);
}

.p-integration__state[data-tone='ok'] i {
  background: var(--ok);
}

.p-integration__state[data-tone='warn'] i {
  background: var(--warn);
}

.p-integration__state[data-tone='err'] i {
  background: var(--err);
}

.p-integration__next,
.p-integration__problem {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg);
  background: var(--fill-1);
}

.p-integration__problem {
  display: flex;
  flex-direction: column;
  gap: 2px;
  box-shadow: inset 2px 0 0 var(--err);
}

.p-integration__problem strong {
  font-weight: 500;
  overflow-wrap: anywhere;
}

.p-integration__problem span {
  color: var(--fg-subtle);
}

.p-integration__problem button {
  align-self: flex-start;
  margin-top: 6px;
}

.p-integration__facts {
  display: flex;
  flex-direction: column;
  margin: 0;
}

.p-integration__facts > div {
  display: grid;
  grid-template-columns: 160px minmax(0, 1fr);
  align-items: center;
  gap: 12px;
  min-height: 34px;
  font-size: 13px;
}

.p-integration__facts dt {
  color: var(--fg-subtle);
}

.p-integration__facts dd {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  margin: 0;
  color: var(--fg);
}

.p-integration__facts dd > span:first-child,
.p-integration__places {
  min-width: 0;
  overflow-wrap: anywhere;
}

.p-integration__facts .is-quiet {
  color: var(--fg-faint);
}

.p-integration__link {
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-integration__links {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.p-integration__links label {
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-integration__links > div {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-integration__links > div > :first-child {
  flex: 1;
  min-width: 0;
}

.p-integration__links small {
  font-size: 12px;
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-integration__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.p-integration__tested {
  flex: 1 1 200px;
  min-width: 0;
  font-size: 12.5px;
  overflow-wrap: anywhere;
  color: var(--err);
}

.p-integration__tested.is-ok {
  color: var(--ok);
}

.p-integration__disconnect {
  margin-left: auto;
}

@container (max-width: 520px) {
  .p-integration__facts > div {
    grid-template-columns: minmax(0, 1fr);
    gap: 2px;
    padding: 6px 0;
  }
}
</style>
