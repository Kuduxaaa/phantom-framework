<script setup lang="ts">
/**
 * Settings › Diagnostics › Usage: what the workspace holds (traffic,
 * bodies, files, findings) and did over a period (scans, requests sent
 * to targets, model tokens and estimated cost).
 */

import { computed, onMounted, ref, watch } from 'vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { systemApi } from '@/api/resources'
import type { WorkspaceUsage } from '@/api/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { formatBytes } from '@/utils/format'

const ui = useUiStore()

const days = ref<number>(30)
const usage = ref<WorkspaceUsage | null>(null)

const PERIODS: SelectOption[] = [7, 30, 90, 365].map((value) => ({ value: String(value), label: t('settings.usage.days', { days: value }) }))

const number = new Intl.NumberFormat()
const totals = computed(() => usage.value ? [
  { label: t('settings.usage.flows'), value: number.format(usage.value.flows) },
  { label: t('settings.usage.traffic'), value: formatBytes(usage.value.traffic_bytes) },
  { label: t('settings.usage.bodies'), value: formatBytes(usage.value.body_store_bytes) },
  { label: t('settings.usage.files'), value: formatBytes(usage.value.file_bytes) },
  { label: t('settings.usage.findings'), value: number.format(usage.value.findings) },
  { label: t('settings.usage.scans'), value: number.format(usage.value.scans) },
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
  font-size: var(--t-sm);
  font-weight: 400;
}

.p-usage__totals dd {
  margin: 2px 0 0;
  font-family: var(--font-mono);
  font-size: var(--t-xl);
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

</style>
