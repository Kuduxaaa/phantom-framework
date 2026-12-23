<script setup lang="ts">
/**
 * Every AI connection in one list: model providers (Standard AI) and
 * external agents (Bridge), filtered by type, revoked tokens on request.
 * Above it only what needs the user now (calls waiting for approval, a
 * provider whose test failed); below it the switch that cuts every
 * external agent at once. With nothing configured yet, the two kinds
 * are offered instead.
 */

import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Translation as I18nT } from 'vue-i18n'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { useAiComposer } from '@/composables/useAiComposer'
import { t, tn } from '@/i18n'
import { formatNumber } from '@/i18n/format'
import { useConnectionsStore } from '@/stores/connections'
import { useProvidersStore } from '@/stores/providers'
import { useUiStore } from '@/stores/ui'
import { type AttentionStep, attentionSteps } from '@/utils/connections/nextSteps'
import { type ConnectionKind, connectionRows } from '@/utils/connections/unified'
import PConnMcpSwitch from '../connections/PConnMcpSwitch.vue'
import PAiConnRow from './PAiConnRow.vue'
import PAiKinds from './PAiKinds.vue'
import PAiSteps from './PAiSteps.vue'
import './ai.css'

type Filter = 'all' | ConnectionKind

const connections = useConnectionsStore()
const providers = useProvidersStore()
const composer = useAiComposer()
const ui = useUiStore()
const router = useRouter()

const filter = ref<Filter>('all')
const withRevoked = ref<boolean>(false)

const all = computed(() => connectionRows(providers.items, connections.tokens, connections.agents, connections.model?.presets ?? [], withRevoked.value))
const rows = computed(() => all.value.filter((row) => filter.value === 'all' || row.kind === filter.value))
const revoked = computed<number>(() => connections.tokens.filter((token) => token.status === 'revoked').length)

const mixed = computed<boolean>(() => new Set(all.value.map((row) => row.kind)).size > 1)
const attention = computed<AttentionStep[]>(() => attentionSteps(providers.items, connections.status?.approvals_pending ?? 0))

const FILTERS = computed(() => [
  { value: 'all' as const,      label: t('ai.connections.all', { count: formatNumber(all.value.length) }) },
  { value: 'standard' as const, label: t('ai.connections.standard', { count: formatNumber(all.value.filter((row) => row.kind === 'standard').length) }) },
  { value: 'bridge' as const,   label: t('ai.connections.bridge', { count: formatNumber(all.value.filter((row) => row.kind === 'bridge').length) }) },
])

/**
 * Do what a step offers: review the waiting calls, or test again.
 */
async function run(step: AttentionStep): Promise<void> {
  if (step.targetId === undefined) {
    await router.push('/agent')

    return
  }

  try {
    const result = await providers.test(step.targetId)

    ui.notify(result.ok ? tn('ai.attention.testOk', result.model_count) : result.message ?? t('ai.attention.testFailed'), result.ok ? 'neutral' : 'danger')
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(() => void connections.refresh())
</script>

<template>
  <div class="p-ai-section">
    <div v-if="connections.status?.dev_mode" class="p-ai-banner is-warn" role="alert">
      <PIcon name="eye" :size="16" />
      <div>
        <strong>{{ t('ai.attention.devTitle') }}</strong>
        <I18nT keypath="ai.attention.devText" tag="span" scope="global">
          <template #env><code class="p-conn-mono">PHANTOM_MCP_AUTH=dev</code></template>
        </I18nT>
      </div>
    </div>

    <PAiSteps v-if="attention.length" :steps="attention" @run="run" />

    <div v-if="all.length || revoked" class="p-ai-block">
      <div v-if="mixed || revoked" class="p-ai-toolbar">
        <PSegmented v-if="mixed" v-model="filter" :options="FILTERS" :label="t('ai.connections.show')" />

        <label v-if="revoked" class="p-conn-field">
          <PToggle v-model="withRevoked" :aria-label="t('ai.connections.showRevoked')" />
          {{ t('ai.connections.revokedCount', { count: formatNumber(revoked) }) }}
        </label>
      </div>

      <div v-if="rows.length" class="p-conn-list p-ai-list" role="list" :aria-label="t('ai.connections.list')">
        <PAiConnRow v-for="row in rows" :key="row.key" :row="row" />
      </div>

      <p v-else class="p-conn-empty">{{ t('ai.connections.emptyType') }}</p>
    </div>

    <PAiKinds v-else :heading="t('ai.kinds.empty')" @add="(kind) => composer.add(kind)" />

    <PConnMcpSwitch />
  </div>
</template>
