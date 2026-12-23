<script setup lang="ts">
/**
 * Top of the findings page: the vault, a quiet pulse row (total with its
 * severity mix, open, validated, reported), search, export of what is
 * shown (JSON, CSV or SARIF, under the export redaction policy), import,
 * possible duplicates to review, and recording a finding by hand.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { Finding } from '@/types'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import type { FindingExportFormat } from '@/utils/findingExport'
import { findingTotals } from '@/utils/findingView'

interface Props {
  vaultName: string
  all:       Finding[]
  shown:     number
  canRecord: boolean
  duplicates?: number
  canReveal?:  boolean
  exporting?:  boolean
}

const props = withDefaults(defineProps<Props>(), { duplicates: 0, canReveal: false, exporting: false })

const query = defineModel<string>('query', { required: true })

const emit = defineEmits<{
  export: [format: FindingExportFormat, reveal: boolean]
  menu: []
  import: []
  record: []
  duplicates: []
}>()

const FORMATS: { format: FindingExportFormat; label: string }[] = [
  { format: 'json', label: 'JSON' },
  { format: 'csv', label: 'CSV' },
  { format: 'sarif', label: 'SARIF 2.1.0' },
]

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const

const totals = computed(() => findingTotals(props.all))

const mix = computed(() =>
  SEVERITIES
    .map((sev) => ({ sev: sev.toLowerCase(), count: props.all.filter((finding) => finding.severity === sev).length }))
    .filter((part) => part.count > 0),
)
</script>

<template>
  <header class="p-findings-head">
    <div class="p-findings-head__top">
      <div>
        <h1>Findings</h1>
        <p>{{ [`${totals.open} open${totals.validated ? ` (${totals.validated} validated)` : ''}`, totals.reported && `${totals.reported} reported`].filter(Boolean).join(' · ') }}</p>
      </div>

      <div class="p-findings-head__actions">
        <PButton v-if="duplicates" variant="ghost" @click="emit('duplicates')">
          <template #icon><PIcon name="layers" :size="12" /></template>
          {{ duplicates }} possible {{ duplicates === 1 ? 'duplicate group' : 'duplicate groups' }}
        </PButton>
        <PMoreMenu label="Import and export" @open="emit('menu')">
          <DropdownMenuItem :disabled="!canRecord" @select="emit('import')">Import findings…</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuLabel>Export {{ shown }} shown</DropdownMenuLabel>
          <DropdownMenuItem v-for="item in FORMATS" :key="item.format" :disabled="!shown || exporting" @select="emit('export', item.format, false)">{{ item.label }}, secrets masked</DropdownMenuItem>
          <template v-if="canReveal">
            <DropdownMenuItem v-for="item in FORMATS" :key="`r-${item.format}`" :disabled="!shown || exporting" @select="emit('export', item.format, true)">{{ item.label }} as recorded</DropdownMenuItem>
          </template>
        </PMoreMenu>
        <PButton variant="primary" :disabled="!canRecord" @click="emit('record')">
          <template #icon><PIcon name="plus" :size="12" /></template>
          Record finding
        </PButton>
      </div>
    </div>

    <label class="p-findings-head__search">
      <PIcon name="search" :size="13" />
      <input v-model="query" type="search" placeholder="Search title, URL, CWE, signature" aria-label="Search findings" />
    </label>
  </header>
</template>

<style scoped>
.p-findings-head {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.p-findings-head__top {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-findings-head h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 22px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.1;
}

.p-findings-head__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-findings-head p {
  margin: 6px 0 0;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-findings-head__search {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  height: 36px;
  padding: 0 12px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  color: var(--fg-faint);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-findings-head__search:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-findings-head__search input {
  flex: 1;
  min-width: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-size: 12.5px;
  color: var(--fg);
}

.p-findings-head__search input::placeholder {
  color: var(--fg-faint);
}
</style>
