<script setup lang="ts">
/**
 * What the model may do in Phantom: the provider agent's grants (a
 * preset, Read only by default, up to Full access, or the matrix) and,
 * for each granted action beyond reading, whether it may run without
 * asking. Everything else waits for your approval in the conversation;
 * the hard rules stay refused whatever is granted.
 */

import { computed } from 'vue'
import PFold from '@/components/molecules/PFold.vue'
import type { PermissionModel } from '@/api/connectionsTypes'
import type { ProviderForm } from '@/composables/useProviderForm'
import { t } from '@/i18n'
import PAiAutoApprove from '../../ai/PAiAutoApprove.vue'
import PConnGrantMatrix from '../PConnGrantMatrix.vue'
import PConnPresetPick from '../PConnPresetPick.vue'
import '../connections.css'
import './providers.css'

interface Props {
  form:  ProviderForm
  model: PermissionModel
}

const props = defineProps<Props>()

const applicable = computed(() => {
  const { bridge: _bridge, ...rest } = props.model.applicable

  return rest
})
</script>

<template>
  <section class="p-composer-section">
    <header class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('connections.providers.grants.title') }}</h3>
      <p class="p-composer-section__hint">{{ t('connections.providers.grants.hint') }}</p>
    </header>

    <PConnPresetPick v-model="form.grants.value" :presets="model.presets" />

    <div>
      <PFold :title="t('ai.autoApprove.title')" :note="t('ai.autoApprove.none')" :open="form.autoApprove.value.length > 0">
        <PAiAutoApprove v-model="form.autoApprove.value" :grants="form.grants.value" />
      </PFold>
      <PFold :title="t('ai.editor.permissions')" :note="t('ai.editor.permissionsNote')">
        <PConnGrantMatrix v-model="form.grants.value" :applicable="applicable" />
      </PFold>
    </div>
  </section>
</template>
