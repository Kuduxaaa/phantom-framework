<script setup lang="ts">
/**
 * Where the provider is and how Phantom signs in: name, base URL,
 * remote or local, the exact host and port a local provider is allowed
 * to reach (confirmed by the user, again whenever it changes), and the
 * credential. A stored credential is never shown: only that it is set
 * and its last four characters.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import type { ProviderForm } from '@/composables/useProviderForm'
import { t } from '@/i18n'
import { providerHint, secretRequired } from '@/utils/connections/providers'
import '../connections.css'
import './providers.css'

interface Props {
  form: ProviderForm
}

const props = defineProps<Props>()

const emit = defineEmits<{ clearSecret: [] }>()

const modes = computed(() => [
  { value: 'remote' as const, label: t('connections.providers.form.remote') },
  { value: 'local' as const,  label: t('connections.providers.form.local') },
])

const draft = computed(() => props.form.draft.value!)
const stored = computed(() => props.form.original.value)
const keyLabel = computed<string>(() => (secretRequired(props.form.preset.value, draft.value.baseUrl) ? t('connections.providers.form.apiKey') : t('connections.providers.form.apiKeyOptional')))
</script>

<template>
  <section class="p-composer-section">
    <header class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('connections.providers.form.connection') }}</h3>
      <p class="p-composer-section__hint">{{ t('connections.providers.form.connectionHint', { hint: providerHint(form.preset.value) }) }}</p>
    </header>

    <div class="p-prov-grid">
      <PFormField :label="t('connections.providers.form.name')" required>
        <PInput v-model="draft.displayName" :placeholder="t('connections.providers.form.namePlaceholder')" />
      </PFormField>

      <PFormField :label="t('connections.providers.form.whereItRuns')">
        <PSegmented v-model="draft.mode" :options="modes" :label="t('connections.providers.form.whereItRuns')" />
      </PFormField>
    </div>

    <PFormField :label="t('connections.providers.form.baseUrl')" required :hint="draft.mode === 'local' ? t('connections.providers.form.baseUrlLocal') : t('connections.providers.form.baseUrlRemote')">
      <PInput v-model="draft.baseUrl" type="url" mono placeholder="https://api.example.com/v1" />
    </PFormField>

    <div v-if="draft.mode === 'local' && form.target.value" class="p-prov-confirm" :class="{ 'is-done': form.confirmed.value || !form.needsConfirm.value }">
      <div>
        <template v-if="form.needsConfirm.value">
          <i18n-t keypath="connections.providers.form.confirmText" tag="span">
            <template #target><code>{{ form.target.value }}</code></template>
          </i18n-t>
          {{ t('connections.providers.form.confirmRefused') }}
        </template>
        <i18n-t v-else keypath="connections.providers.form.authorised" tag="span">
          <template #target><code>{{ form.target.value }}</code></template>
        </i18n-t>
      </div>

      <PButton
        v-if="form.needsConfirm.value"
        :variant="form.confirmed.value ? 'secondary' : 'accent'"
        size="sm"
        :aria-pressed="form.confirmed.value"
        @click="form.confirmed.value = !form.confirmed.value"
      >
        {{ form.confirmed.value ? t('connections.providers.form.confirmed') : t('connections.providers.form.allow', { target: form.target.value ?? '' }) }}
      </PButton>
    </div>
  </section>

  <section class="p-composer-section">
    <header class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('connections.providers.form.credential') }}</h3>
      <p class="p-composer-section__hint">{{ t('connections.providers.form.credentialHint') }}</p>
    </header>

    <p v-if="stored?.has_secret" class="p-prov-secret">
      <i18n-t v-if="stored.secret_last4" keypath="connections.providers.form.secretSetEnds" tag="span">
        <template #last4><b>…{{ stored.secret_last4 }}</b></template>
      </i18n-t>
      <span v-else>{{ t('connections.providers.form.secretSet') }}</span>
      <PButton variant="ghost" size="sm" class="p-conn-danger" @click="emit('clearSecret')">{{ t('common.actions.remove') }}</PButton>
    </p>

    <PFormField :label="keyLabel">
      <PInput v-model="draft.secret" type="password" mono :placeholder="stored?.has_secret ? t('connections.providers.form.keepKey') : t('connections.providers.form.pasteKey')" />
    </PFormField>
  </section>
</template>
