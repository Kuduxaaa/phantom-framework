<script setup lang="ts">
/**
 * Top of the findings page: what is open, validated and reported, the
 * filters (slot), export of what is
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
  workspaceName: string
  all:       Finding[]
  shown:     number
  canRecord: boolean
  duplicates?: number
  canReveal?:  boolean
  exporting?:  boolean
}

const props = withDefaults(defineProps<Props>(), { duplicates: 0, canReveal: false, exporting: false })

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

const totals = computed(() => findingTotals(props.all))

</script>

<template>
  <header class="p-findings-head">
    <div class="p-findings-head__top">
      <div>
        <h1>Findings</h1>
        <p>{{ [`${totals.open} open${totals.validated ? ` (${totals.validated} validated)` : ''}`, totals.reported && `${totals.reported} reported`, shown !== all.length && `${shown} shown`].filter(Boolean).join(' · ') }}</p>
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

    <slot />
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
  font-size: var(--title);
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
</style>
