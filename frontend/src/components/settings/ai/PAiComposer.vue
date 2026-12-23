<script setup lang="ts">
/**
 * The docked sheet every AI & Agents flow opens in. Add connection asks
 * first which kind: Standard AI (provider presets, then the endpoint,
 * key, auto-discovered model, limits and permissions) or Bridge (the
 * client, then name, permissions and expiry, then the issued token with
 * the client's numbered setup). The same sheet edits a provider or a
 * Bridge connection and shows a rotated token.
 */

import { computed, ref, watch } from 'vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { useAiComposer } from '@/composables/useAiComposer'
import { bridgeClients, useBridgeFlow } from '@/composables/useBridgeFlow'
import { useProviderFlow } from '@/composables/useProviderFlow'
import { t } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import { useProvidersStore } from '@/stores/providers'
import { useUiStore } from '@/stores/ui'
import PConnTokenResult from '../connections/PConnTokenResult.vue'
import PConnProviderPresets from '../connections/providers/PConnProviderPresets.vue'
import PAiBridgeClients from './PAiBridgeClients.vue'
import PAiBridgeForm from './PAiBridgeForm.vue'
import PAiComposerFooter from './PAiComposerFooter.vue'
import PAiKinds from './PAiKinds.vue'
import PAiStandardForm from './PAiStandardForm.vue'
import { sheetText } from './composerText'

const composer = useAiComposer()
const connections = useConnectionsStore()
const providers = useProvidersStore()
const ui = useUiStore()
const standard = useProviderFlow()
const bridge = useBridgeFlow()

const kind = ref<'choose' | 'standard' | 'bridge'>('choose')

const sheet = computed(() => composer.sheet.value)
const open = computed<boolean>({ get: () => sheet.value !== null, set: (value) => { if (!value) composer.close() } })
const placeholder = computed<string | undefined>(() => bridgeClients().find((item) => item.key === bridge.client.value)?.placeholder)
const text = computed(() => sheetText(sheet.value, kind.value, standard.form.preset.value?.label ?? null, bridge.client.value))

watch(sheet, (next, previous) => {
  if (!next || next === previous) {
    return
  }

  if (next.mode === 'add') {
    kind.value = next.start
    standard.clear()
    bridge.clear()
  } else if (next.mode === 'provider') {
    kind.value = 'standard'
    standard.edit(next.provider)
  } else if (next.mode === 'token') {
    kind.value = 'bridge'
    bridge.edit(next.token)
  }
}, { immediate: true })

/**
 * One step back inside Add connection.
 */
function back(): void {
  if (kind.value === 'standard' && standard.form.draft.value && sheet.value?.mode === 'add') {
    standard.clear()
  } else if (kind.value === 'bridge' && bridge.client.value && sheet.value?.mode === 'add') {
    bridge.clear()
  } else {
    kind.value = 'choose'
  }
}

/**
 * Save the provider or the Bridge connection.
 */
async function submit(): Promise<void> {
  if (kind.value === 'standard') {
    const saved = await standard.submit()

    if (saved) {
      ui.notify(sheet.value?.mode === 'add' ? t('ai.sheet.added', { name: saved.display_name }) : t('ai.sheet.saved', { name: saved.display_name }))
      composer.close()
    }

    return
  }

  const client = bridge.client.value ?? 'claude_code'
  const result = await bridge.submit()

  if (result) {
    composer.issued(result, client)
  } else if (result === null) {
    composer.close()
  }
}
</script>

<template>
  <PComposer v-model:open="open" :title="text.title" :description="text.description" size="lg">
    <PConnTokenResult v-if="sheet?.mode === 'issued'" :issued="sheet.issued" :rotated="sheet.rotated" :client="sheet.client" />

    <PAiKinds v-else-if="kind === 'choose'" :heading="t('ai.kinds.choose')" @add="(next) => (kind = next)" />

    <template v-else-if="kind === 'standard'">
      <PConnProviderPresets v-if="!standard.form.draft.value && providers.catalog" :presets="providers.catalog.presets" @pick="standard.pick" />
      <PAiStandardForm v-else-if="standard.form.draft.value" :flow="standard" />
    </template>

    <template v-else>
      <PAiBridgeClients v-if="!bridge.client.value && !bridge.form.original.value" @pick="bridge.choose" />
      <PAiBridgeForm v-else-if="connections.model" :form="bridge.form" :model="connections.model" :placeholder="placeholder" />
      <p v-if="bridge.error.value" class="p-conn-error" role="alert">{{ bridge.error.value }}</p>
    </template>

    <template #footer="{ close }">
      <PAiComposerFooter :sheet="sheet" :kind="kind" :standard="standard" :bridge="bridge" @back="back" @close="close" @submit="submit" />
    </template>
  </PComposer>
</template>
