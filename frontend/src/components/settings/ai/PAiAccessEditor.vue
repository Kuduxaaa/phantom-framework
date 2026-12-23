<script setup lang="ts">
/**
 * The permissions of one connection, edited in place: the preset, then,
 * folded, what a model provider runs without asking and the matrix. Saving applies
 * to the connection's next call (a Bridge token's open streams close).
 * A Bridge token limited to some vaults before AI access became global
 * says so and can be made global here.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFold from '@/components/molecules/PFold.vue'
import type { Grants, PermissionModel } from '@/api/connectionsTypes'
import { t, tn } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import { useProvidersStore } from '@/stores/providers'
import { useUiStore } from '@/stores/ui'
import { normalize, sameGrants } from '@/utils/connections/grants'
import { askingGrants } from '@/utils/connections/providers'
import { type ConnectionRow, KIND_LABELS } from '@/utils/connections/unified'
import PConnGrantMatrix from '../connections/PConnGrantMatrix.vue'
import PConnPresetPick from '../connections/PConnPresetPick.vue'
import PAiAutoApprove from './PAiAutoApprove.vue'
import './ai.css'

interface Props {
  row:   ConnectionRow
  model: PermissionModel
}

const props = defineProps<Props>()

const connections = useConnectionsStore()
const providers = useProvidersStore()
const ui = useUiStore()

const stored = computed<Grants>(() => props.row.provider?.grants ?? props.row.token?.grants ?? {})
const storedAuto = computed<string[]>(() => props.row.provider?.auto_approve ?? [])

const grants = ref<Grants>({})
const autoApprove = ref<string[]>([])
const saving = ref<boolean>(false)

const applicable = computed<Grants>(() => {
  if (!props.row.provider) {
    return props.model.applicable
  }

  const { bridge: _bridge, ...rest } = props.model.applicable

  return rest
})

const autoNote = computed<string>(() => (autoApprove.value.length ? t('ai.autoApprove.count', { on: autoApprove.value.length, total: askingGrants(grants.value).length }) : t('ai.autoApprove.none')))

const changed = computed<boolean>(() => !sameGrants(stored.value, grants.value) || [...storedAuto.value].sort().join() !== [...autoApprove.value].sort().join())

watch([stored, storedAuto], () => {
  grants.value = normalize(stored.value)
  autoApprove.value = [...storedAuto.value]
}, { immediate: true })

watch(grants, (value) => {
  const allowed = askingGrants(value)

  autoApprove.value = autoApprove.value.filter((key) => allowed.includes(key))
})

/**
 * Save the grants (and, for a provider, what runs without asking).
 */
async function save(): Promise<void> {
  saving.value = true

  try {
    if (props.row.provider) {
      await providers.setGrants(props.row.provider.id, { grants: normalize(grants.value), auto_approve: autoApprove.value })
      ui.notify(t('ai.editor.saved', { name: props.row.name }))
    } else if (props.row.token) {
      await connections.update(props.row.token.id, { grants: normalize(grants.value) })
    }
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

/**
 * Let a restricted Bridge token reach every vault.
 */
async function makeGlobal(): Promise<void> {
  try {
    await connections.update(props.row.token!.id, { all_vaults: true, vault_ids: [] })
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <section class="p-ai-editor" :aria-label="t('ai.editor.label', { name: row.name })">
    <header class="p-ai-editor__head">
      <div>
        <h3>{{ row.name }} <span class="p-ai-kind-badge" :data-kind="row.kind">{{ KIND_LABELS[row.kind] }}</span></h3>
        <p v-if="row.token && !row.token.all_vaults">
          {{ tn('ai.editor.limited', row.token.vault_ids.length) }}
          <button type="button" class="p-ai-link" @click="makeGlobal">{{ t('ai.editor.allowAll') }}</button>
        </p>
        <p v-else>{{ row.provider ? t('ai.editor.everyProvider') : t('ai.editor.everyToken') }}</p>
      </div>

      <div class="p-conn-actions">
        <PButton v-if="changed" variant="ghost" size="sm" @click="grants = normalize(stored); autoApprove = [...storedAuto]">{{ t('common.actions.reset') }}</PButton>
        <PButton variant="accent" size="sm" :disabled="!changed || saving" @click="save">{{ saving ? t('common.states.saving') : t('common.actions.save') }}</PButton>
      </div>
    </header>

    <div class="p-ai-editor__part">
      <PConnPresetPick v-model="grants" :presets="model.presets" />
    </div>

    <div class="p-ai-editor__folds">
      <PFold v-if="row.provider" :title="t('ai.autoApprove.title')" :note="autoNote">
        <PAiAutoApprove v-model="autoApprove" :grants="grants" />
      </PFold>
      <PFold :title="t('ai.editor.permissions')" :note="t('ai.editor.permissionsNote')">
        <PConnGrantMatrix v-model="grants" :applicable="applicable" />
      </PFold>
    </div>
  </section>
</template>
