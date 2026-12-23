<script setup lang="ts">
/**
 * Everything about the history table that is not a filter: where a request
 * opens, which columns are shown (Path is always on), highlighting what is
 * in scope, and HAR. Export takes the selection, or every request the
 * filters match, with secrets masked unless the policy allows them.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PHarImport from '@/components/proxy/har/PHarImport.vue'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { FLOW_COLUMNS, useFlowTablePrefs, type FlowColumn } from '@/composables/useFlowTablePrefs'
import { useHarExport } from '@/composables/useHarExport'
import { proxyApi } from '@/api/resources'
import { useAccessStore } from '@/stores/access'
import { useVaultsStore } from '@/stores/vaults'
import { useUiStore } from '@/stores/ui'
import type { DetailLayout } from '@/utils/detailLayout'
import { harScopeLabel, type HarExportScope } from '@/utils/har'

interface Props {
  scope:    HarExportScope
  filtered: boolean
  forced:   boolean
}

const props = defineProps<Props>()

const layout = defineModel<DetailLayout>('layout', { required: true })

const COLUMN_LABELS: Record<FlowColumn, string> = {
  star:     'Bookmark',
  tags:     'Tags',
  id:       '#',
  method:   'Method',
  host:     'Host',
  path:     'Path',
  status:   'Status',
  mime:     'Type',
  size:     'Size',
  duration: 'Time',
  source:   'Source',
  time:     'Captured at',
}

const prefs = useFlowTablePrefs()
const router = useRouter()
const importing = ref<boolean>(false)

const exporter = useHarExport(() => props.scope)
const access = useAccessStore()
const vaults = useVaultsStore()
const ui = useUiStore()

/**
 * Check access for the selected requests, or for every request the
 * filters match (capped). The ids are resolved here and carried to the
 * Access check tool's setup screen.
 */
async function accessCheck(): Promise<void> {
  const vault = vaults.activeId

  if (vault === null) {
    return
  }

  try {
    let ids = props.scope.ids

    if (!ids.length) {
      const flows = await proxyApi.flows(vault, { ...props.scope.query, limit: 1000 })

      ids = flows.map((flow) => flow.id)
    }

    if (!ids.length) {
      ui.notify('No requests to check')

      return
    }

    access.fromSelection(ids.slice(0, 1000))
  } catch (error) {
    ui.fail(error)
  }
}
const label = computed<string>(() => harScopeLabel(props.scope, props.filtered))
</script>

<template>
  <DropdownMenu @update:open="(open: boolean) => open && exporter.loadPolicy()">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-history__table" aria-label="Table options" title="Table options"><PIcon name="settings" :size="15" /></button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" class="w-64">
      <DropdownMenuLabel>Open a request</DropdownMenuLabel>
      <DropdownMenuRadioGroup :model-value="layout" @update:model-value="(value) => (layout = value as DetailLayout)">
        <DropdownMenuRadioItem value="bottom">Below the table</DropdownMenuRadioItem>
        <DropdownMenuRadioItem value="right">Beside the table</DropdownMenuRadioItem>
      </DropdownMenuRadioGroup>
      <p v-if="forced" class="p-history__forced">Shown below while the window is narrow.</p>

      <DropdownMenuSeparator />

      <DropdownMenuSub>
        <DropdownMenuSubTrigger>Columns</DropdownMenuSubTrigger>
        <DropdownMenuSubContent>
          <DropdownMenuCheckboxItem
            v-for="column in FLOW_COLUMNS"
            :key="column"
            :model-value="prefs.visibility.value[column] !== false"
            :disabled="column === 'path'"
            @select.prevent="prefs.visibility.value = { ...prefs.visibility.value, [column]: prefs.visibility.value[column] === false }"
          >
            {{ COLUMN_LABELS[column] }}
          </DropdownMenuCheckboxItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem @select="prefs.resetLayout()">Reset the table</DropdownMenuItem>
        </DropdownMenuSubContent>
      </DropdownMenuSub>

      <DropdownMenuCheckboxItem :model-value="prefs.highlightScope.value" @select.prevent="prefs.highlightScope.value = !prefs.highlightScope.value">
        Highlight requests in scope
      </DropdownMenuCheckboxItem>

      <DropdownMenuSeparator />

      <DropdownMenuItem @select="accessCheck">Access check {{ label }}</DropdownMenuItem>

      <DropdownMenuSeparator />

      <DropdownMenuSub>
        <DropdownMenuSubTrigger :disabled="exporter.exporting.value">Export as HAR</DropdownMenuSubTrigger>
        <DropdownMenuSubContent class="w-64">
          <DropdownMenuLabel>{{ label }}</DropdownMenuLabel>
          <DropdownMenuItem @select="exporter.review(false, label)">Secrets masked</DropdownMenuItem>
          <DropdownMenuItem v-if="exporter.canReveal.value" @select="exporter.review(true, label)">As captured</DropdownMenuItem>
          <DropdownMenuItem v-else @select="router.push('/settings?section=privacy')">Always masked. Change in Settings</DropdownMenuItem>
        </DropdownMenuSubContent>
      </DropdownMenuSub>
      <DropdownMenuItem @select="importing = true">Import HAR…</DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>

  <PHarImport v-if="importing" v-model:open="importing" />
</template>

<style scoped>
.p-history__table {
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-subtle);
}

.p-history__table:hover,
.p-history__table[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-history__forced {
  margin: 0;
  padding: 2px 10px 6px;
  font-size: 12px;
  color: var(--fg-faint);
}
</style>
