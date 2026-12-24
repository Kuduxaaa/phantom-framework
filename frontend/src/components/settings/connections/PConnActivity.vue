<script setup lang="ts">
/**
 * Activity: the audit trail, newest first, filtered by agent and
 * outcome from one toolbar and paged with "Load older". Each row is one
 * line: outcome, operation, agent, resource and action, and time;
 * the error code and object references sit in its tooltip. Arguments
 * and content are never recorded. Above it, the trail's integrity
 * (`PAuditIntegrity`): sealed, verified, exportable.
 */

import { computed, onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import { connectionsApi } from '@/api/resources'
import type { AuditOutcome, AuditQuery, AuditRead } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { useConnectionsStore } from '@/stores/connections'
import { relative } from '@/utils/connections/expiry'
import PAuditIntegrity from './PAuditIntegrity.vue'
import './connections.css'
import './activity.css'

const connections = useConnectionsStore()

const agent = ref<string>('')
const outcome = ref<string>('')
const rows = ref<AuditRead[]>([])
const next = ref<number | null>(null)
const loading = ref<boolean>(false)
const error = ref<string | null>(null)

const agentOptions = computed(() => [{ value: '', label: t('connections.activity.allAgents') }, ...connections.agents.map((item) => ({ value: item.id, label: item.display_name }))])
const outcomeOptions = computed(() => [
  { value: '',       label: t('connections.activity.anyOutcome') },
  { value: 'ok',     label: t('connections.activity.allowed') },
  { value: 'denied', label: t('connections.activity.denied') },
  { value: 'error',  label: t('connections.activity.failed') },
])

const OUTCOMES = new Set<string>(['ok', 'denied', 'error'])

/**
 * Load the first page, or the next older one.
 */
async function load(more = false): Promise<void> {
  loading.value = true

  const query: AuditQuery = {
    agent_id: agent.value || undefined,
    outcome:  (outcome.value || undefined) as AuditOutcome | undefined,
    before:   more ? next.value ?? undefined : undefined,
    limit:    50,
  }

  try {
    const page = await connectionsApi.activity(query)

    rows.value = more ? [...rows.value, ...page.items] : page.items
    next.value = page.next_before
    error.value = null
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : t('connections.activity.loadFailed')
  } finally {
    loading.value = false
  }
}

/**
 * Who acted in a row.
 */
function actor(row: AuditRead): string {
  return row.agent_name ?? (row.actor === 'user' ? t('connections.activity.you') : row.actor === 'dev' ? t('connections.activity.devMode') : t('connections.activity.unknown'))
}

/**
 * The outcome of a row in words.
 */
function outcomeLabel(outcome: string): string {
  return OUTCOMES.has(outcome) ? t(`connections.activity.outcomes.${outcome as 'ok' | 'denied' | 'error'}`) : outcome
}

/**
 * The details of a row that do not fit its line.
 */
function details(row: AuditRead): string {
  return [
    row.error_code ? t('connections.activity.error', { code: row.error_code }) : '',
    row.object_refs ? Object.entries(row.object_refs).map(([key, value]) => `${key}=${value}`).join(' ') : '',
    row.at ? formatDateTime(new Date(row.at)) : '',
  ].filter(Boolean).join('\n')
}

watch([agent, outcome], () => void load())

onMounted(() => void load())
</script>

<template>
  <div class="p-conn-page">
    <PAuditIntegrity />

    <div class="p-activity__toolbar" role="toolbar" :aria-label="t('connections.activity.filterLabel')">
      <label><span class="p-activity__sr">{{ t('connections.activity.agent') }}</span><PSelect v-model="agent" :options="agentOptions" size="sm" /></label>
      <label><span class="p-activity__sr">{{ t('connections.activity.outcome') }}</span><PSelect v-model="outcome" :options="outcomeOptions" size="sm" /></label>
      <PButton class="p-activity__refresh" variant="ghost" size="sm" :disabled="loading" @click="load()">
        <template #icon><PIcon name="refresh" :size="13" /></template>
        {{ t('connections.activity.refresh') }}
      </PButton>
    </div>

    <p v-if="error" class="p-conn-error" role="alert">{{ error }} <PButton variant="ghost" size="sm" @click="load()">{{ t('connections.activity.retry') }}</PButton></p>

    <ol v-else-if="rows.length" class="p-conn-list p-activity__list" :aria-label="t('connections.activity.trail')">
      <li v-for="row in rows" :key="row.id" class="p-activity__row" :title="details(row) || undefined">
        <span class="p-activity__outcome" :class="`is-${row.outcome}`">{{ outcomeLabel(row.outcome) }}</span>
        <strong class="p-activity__op">{{ row.operation }}</strong>
        <span class="p-activity__agent">{{ actor(row) }}</span>
        <span class="p-activity__grant">{{ row.resource ? `${row.resource}${row.action ? `.${row.action}` : ''}` : '' }}</span>
        <time :datetime="row.at ?? undefined">{{ relative(row.at) }}</time>
      </li>
    </ol>

    <div v-else-if="loading" class="phantom-skeleton p-conn-loading" role="status" aria-busy="true" :aria-label="t('connections.activity.loading')" />

    <div v-else class="p-conn-empty">
      <strong>{{ agent || outcome ? t('connections.activity.emptyFiltered') : t('connections.activity.emptyYet') }}</strong>
      <span>{{ t('connections.activity.emptyText') }}</span>
    </div>

    <p class="p-conn-meta">{{ t('connections.activity.meta') }}</p>

    <PButton v-if="next !== null && !error" class="p-activity__more" variant="secondary" size="md" :disabled="loading" @click="load(true)">{{ loading ? t('common.states.loading') : t('connections.activity.loadOlder') }}</PButton>
  </div>
</template>
