<script setup lang="ts">
/**
 * Bridge, step two (and editing a Bridge connection): its name, what it
 * may do (a preset, Read only to Full access, or the matrix) and when
 * its token expires. The token reaches every vault; one limited to some
 * vaults before that can be made global here.
 */

import { computed } from 'vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PFold from '@/components/molecules/PFold.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import type { PermissionModel } from '@/api/connectionsTypes'
import type { TokenForm } from '@/composables/useTokenForm'
import { t, tn } from '@/i18n'
import { EXPIRY_OPTIONS, describeExpiry } from '@/utils/connections/expiry'
import PConnGrantMatrix from '../connections/PConnGrantMatrix.vue'
import PConnPresetPick from '../connections/PConnPresetPick.vue'
import './ai.css'

interface Props {
  form:         TokenForm
  model:        PermissionModel
  placeholder?: string
}

const props = defineProps<Props>()

const hint = computed<string>(() => props.placeholder ?? t('ai.bridgeForm.placeholder'))
</script>

<template>
  <section class="p-composer-section">
    <div class="p-composer-row p-composer-row--wide-first">
      <PFormField :label="t('ai.bridgeForm.name')" required :hint="t('ai.bridgeForm.nameHint')">
        <PInput v-model="form.name.value" :placeholder="hint" autofocus />
      </PFormField>

      <PFormField :label="t('ai.bridgeForm.note')" :hint="t('ai.bridgeForm.noteHint')">
        <PInput v-model="form.description.value" :placeholder="t('ai.bridgeForm.notePlaceholder')" />
      </PFormField>
    </div>

    <p v-if="form.restricted.value" class="p-ai-note">
      {{ tn('ai.bridgeForm.limited', form.original.value!.vault_ids.length) }}
      <label class="p-conn-field"><PToggle v-model="form.makeGlobal.value" :aria-label="t('ai.bridgeForm.allowAll')" /> {{ t('ai.bridgeForm.allowAll') }}</label>
    </p>
  </section>

  <section class="p-composer-section">
    <header class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('ai.bridgeForm.permissions') }}</h3>
      <p class="p-composer-section__hint">{{ t('ai.bridgeForm.permissionsHint') }}</p>
    </header>

    <PConnPresetPick v-model="form.grants.value" :presets="model.presets" />
    <PFold :title="t('ai.editor.permissions')" :note="t('ai.editor.permissionsNote')">
      <PConnGrantMatrix v-model="form.grants.value" :applicable="model.applicable" />
    </PFold>
  </section>

  <section class="p-composer-section">
    <header class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('ai.bridgeForm.expiry') }}</h3>
      <p v-if="form.original.value" class="p-composer-section__hint">{{ t('ai.bridgeForm.expiryNow', { text: describeExpiry(form.original.value.expires_at) }) }}</p>
    </header>

    <label v-if="form.original.value" class="p-conn-field">
      <PToggle :model-value="!form.keepExpiry.value" :aria-label="t('ai.bridgeForm.changeExpiry')" @update:model-value="(value: boolean) => (form.keepExpiry.value = !value)" />
      {{ t('ai.bridgeForm.changeExpiry') }}
    </label>

    <div v-if="!form.keepExpiry.value" class="p-ai-expiry">
      <PSegmented v-model="form.expiry.value" :options="EXPIRY_OPTIONS" :label="t('ai.bridgeForm.expiresAfter')" />
      <input v-if="form.expiry.value === 'custom'" v-model="form.customDate.value" type="date" class="p-ai-date" :aria-label="t('ai.bridgeForm.expiryDate')" />
    </div>
  </section>
</template>
