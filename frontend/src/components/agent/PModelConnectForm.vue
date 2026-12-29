<script setup lang="ts">
/**
 * What the chosen provider needs, and nothing more: its key, or for a
 * local one the address Phantom may reach, which the user allows with a
 * click; then the model, listed by the provider itself (typed by hand
 * when it cannot list); then what the model may do.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PChoiceList, { type Choice } from '@/components/molecules/PChoiceList.vue'
import type { ModelAccess, ModelConnect } from '@/composables/useModelConnect'
import { useModelDiscovery } from '@/composables/useModelDiscovery'
import { t } from '@/i18n'
import { providerHint, secretRequired } from '@/utils/connections/providers'

interface Props {
  connect: ModelConnect
}

const props = defineProps<Props>()

const form = props.connect.form
const discovery = useModelDiscovery(form)

const draft = computed(() => form.draft.value!)
const local = computed<boolean>(() => draft.value.mode === 'local')
const custom = computed<boolean>(() => draft.value.kind === 'openai_compatible')
const needsKey = computed<boolean>(() => secretRequired(form.preset.value, draft.value.baseUrl))
const insecure = computed<boolean>(() => !local.value && form.endpoint.value?.scheme === 'http')
const found = computed<boolean>(() => discovery.state.value === 'ok' && discovery.models.value.length > 0)
const typed = computed<boolean>(() => discovery.state.value === 'failed' || (discovery.state.value === 'ok' && !found.value))

const hint = computed<string>(() => providerHint(form.preset.value))
const target = computed<string>(() => form.target.value ?? '')
const asking = computed<boolean>(() => form.needsConfirm.value && !form.confirmed.value && target.value !== '')
const looking = computed<boolean>(() => discovery.state.value === 'listing')
const failure = computed<string | null>(() => (discovery.state.value === 'failed' ? discovery.message.value : null))

const options = computed(() => discovery.models.value.map((model) => ({ value: model.id, label: model.label })))

function allow(): void {
  form.confirmed.value = true
}

function retry(): void {
  void discovery.run()
}

const levels = computed<Choice<ModelAccess>[]>(() => [
  { value: 'read_only',          title: t('agent.connect.access.read'), text: t('agent.connect.access.readText') },
  { value: 'testing_partner',    title: t('agent.connect.access.help'), text: t('agent.connect.access.helpText') },
  { value: 'full_access',        title: t('agent.connect.access.full'), text: t('agent.connect.access.fullText') },
])
</script>

<template>
  <div class="p-model-form">
    <PFormField v-if="local || custom" :label="t('agent.connect.address')">
      <PInput v-model="draft.baseUrl" type="url" mono placeholder="https://api.example.com/v1" />
    </PFormField>

    <PFormField v-if="!local || custom" :label="needsKey ? t('agent.connect.apiKey') : t('agent.connect.apiKeyOptional')" :hint="custom ? undefined : hint">
      <PInput v-model="draft.secret" type="password" mono :autofocus="!custom" :placeholder="needsKey ? t('agent.connect.paste') : t('agent.connect.noKey')" />
    </PFormField>

    <div v-if="asking" class="p-model-form__allow">
      <p>{{ t('agent.connect.allowText', { target }) }}</p>
      <PButton variant="secondary" @click="allow">{{ t('agent.connect.allow') }}</PButton>
    </div>

    <p v-if="insecure" class="p-model-form__error" role="alert">{{ t('connections.providers.problems.https') }}</p>
    <p v-else-if="looking" class="p-model-form__note" role="status">{{ t('agent.connect.looking') }}</p>
    <p v-else-if="failure" class="p-model-form__error" role="alert">
      {{ failure }}
      <button type="button" @click="retry">{{ t('common.actions.retry') }}</button>
    </p>

    <template v-if="found || typed">
      <p class="p-model-form__residency" :class="{ 'p-model-form__residency--remote': !local }" role="note">
        {{ local ? t('agent.connect.residencyLocal', { target }) : t('agent.connect.residencyRemote', { target }) }}
      </p>

      <PFormField :label="t('agent.connect.model')">
        <PSelect v-if="found" v-model="draft.model" :options="options" />
        <PInput v-else v-model="draft.model" mono :placeholder="t('agent.connect.modelName')" />
      </PFormField>

      <div>
        <h3>{{ t('agent.connect.access.title') }}</h3>
        <PChoiceList v-model="connect.access.value" :choices="levels" :label="t('agent.connect.access.title')" />
      </div>
    </template>

    <p v-if="connect.error.value" class="p-model-form__error" role="alert">{{ connect.error.value }}</p>
  </div>
</template>

<style scoped>
.p-model-form {
  display: flex;
  flex-direction: column;
  gap: 22px;
}

.p-model-form h3 {
  margin: 0 0 6px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-model-form__allow {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.p-model-form__allow p,
.p-model-form__note,
.p-model-form__error {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-model-form div > .p-model-form__note {
  margin-top: 10px;
}

.p-model-form__residency {
  margin: 0;
  padding: 10px 12px;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
  background: var(--bg-sunken);
  border-left: 2px solid var(--ok);
  border-radius: var(--r-2);
}

.p-model-form__residency--remote {
  border-left-color: var(--warn);
}

.p-model-form__error {
  color: var(--err);
}

.p-model-form__error button {
  margin-left: 6px;
  font-weight: 500;
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 3px;
}
</style>
