<script setup lang="ts">
/**
 * Settings › Diagnostics › Usage: what each vault holds (traffic, files,
 * findings) and did over a period (scans, requests sent to targets,
 * model tokens and estimated cost), with totals and the shared body
 * store. A row's menu opens that vault.
 */

import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { systemApi } from '@/api/resources'
import type { VaultUsage, WorkspaceUsage } from '@/api/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { formatBytes } from '@/utils/format'
import { onMenuKey } from '@/utils/menuKey'
import type { MenuItem } from '@/utils/menus/types'

const ui = useUiStore()
const vaults = useVaultsStore()
const router = useRouter()

const days = ref<number>(30)
const usage = ref<WorkspaceUsage | null>(null)

const PERIODS: SelectOption[] = [7, 30, 90, 365].map((value) => ({ value: String(value), label: t('settings.usage.days', { days: value }) }))
const MENU: MenuItem<'open'>[] = [{ id: 'open', label: t('settings.usage.open'), icon: 'vault' }]

const number = new Intl.NumberFormat()
const totals = computed(() => usage.value ? [
  { label: t('settings.usage.flows'), value: number.format(usage.value.flows) },
  { label: t('settings.usage.bodies'), value: formatBytes(usage.value.body_store_bytes) },
  { label: t('settings.usage.files'), value: formatBytes(usage.value.file_bytes) },
  { label: t('settings.usage.sent'), value: number.format(usage.value.requests_sent) },
  { label: t('settings.usage.tokens'), value: number.format(usage.value.model_tokens) },
  { label: t('settings.usage.cost'), value: `$${usage.value.estimated_cost.toFixed(2)}` },
] : [])

async function load(): Promise<void> {
  try {
    usage.value = await systemApi.usage(days.value)
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)
watch(days, load)

function open(row: VaultUsage): void {
  vaults.setActive(row.vault_id)
  void router.push('/overview')
}
</script>

<template>
  <PSettingsCard icon="layers" :title="t('settings.usage.title')" :text="t('settings.usage.text')">
    <div class="p-usage__bar">
      <PSelect :model-value="String(days)" :options="PERIODS" size="sm" :aria-label="t('settings.usage.period')" @update:model-value="(value) => (days = Number(value))" />
    </div>

    <span v-if="usage === null" class="phantom-skeleton p-usage__loading" aria-hidden="true" />

    <template v-else>
      <dl class="p-usage__totals">
        <div v-for="item in totals" :key="item.label">
          <dt>{{ item.label }}</dt>
          <dd>{{ item.value }}</dd>
        </div>
      </dl>

      <p v-if="!usage.vaults.length" class="p-usage__empty">{{ t('settings.usage.empty') }}</p>

      <table v-else class="p-usage__table">
        <thead>
          <tr>
            <th scope="col">{{ t('settings.usage.vault') }}</th>
            <th scope="col">{{ t('settings.usage.flows') }}</th>
            <th scope="col">{{ t('settings.usage.traffic') }}</th>
            <th scope="col">{{ t('settings.usage.files') }}</th>
            <th scope="col">{{ t('settings.usage.findings') }}</th>
            <th scope="col">{{ t('settings.usage.scans') }}</th>
            <th scope="col">{{ t('settings.usage.sent') }}</th>
            <th scope="col">{{ t('settings.usage.tokens') }}</th>
          </tr>
        </thead>
        <tbody>
          <ContextMenu v-for="row in usage.vaults" :key="row.vault_id" :modal="false">
            <ContextMenuTrigger as-child>
              <tr tabindex="0" @keydown="onMenuKey">
                <th scope="row">{{ row.name }}</th>
                <td>{{ number.format(row.flows) }}</td>
                <td>{{ formatBytes(row.traffic_bytes) }}</td>
                <td>{{ formatBytes(row.file_bytes) }}</td>
                <td>{{ number.format(row.findings) }}</td>
                <td>{{ number.format(row.scans) }}</td>
                <td>{{ number.format(row.requests_sent) }}</td>
                <td>{{ number.format(row.model_tokens) }}</td>
              </tr>
            </ContextMenuTrigger>
            <PObjectMenu :items="MENU" :label="row.name" @pick="() => open(row)" />
          </ContextMenu>
        </tbody>
      </table>
    </template>
  </PSettingsCard>
</template>

<style scoped>
.p-usage__bar {
  display: flex;
  justify-content: flex-end;
}

.p-usage__loading {
  display: block;
  height: 64px;
  border-radius: var(--r-2);
}

.p-usage__totals {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 12px;
  margin: 0;
}

.p-usage__totals dt {
  color: var(--fg-muted);
  font-size: 12px;
  font-weight: 400;
}

.p-usage__totals dd {
  margin: 2px 0 0;
  font-family: var(--font-mono);
  font-size: 18px;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-usage__empty {
  margin: 0;
  color: var(--fg-muted);
  font-size: 12px;
}

.p-usage__table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.p-usage__table th,
.p-usage__table td {
  padding: 6px 8px;
  border-bottom: 1px solid var(--line-soft);
  text-align: right;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.p-usage__table th:first-child {
  text-align: left;
  font-weight: 500;
  color: var(--fg);
}

.p-usage__table thead th {
  color: var(--fg-muted);
  font-weight: 500;
}

.p-usage__table tbody tr:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
</style>
