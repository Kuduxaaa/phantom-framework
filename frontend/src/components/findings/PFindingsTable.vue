<script setup lang="ts">
/**
 * Findings table: severity, title with URL or target, status, CWE,
 * signature and age; most severe first. A row opens the inspector; the
 * inspected row is marked. Ctrl/Cmd+click toggles a row into the bulk
 * selection and Shift+click selects a range (`pick`). Right click (or Shift+F10) opens the row's
 * menu (`PFindingRowMenu`); Delete asks to delete it in the row.
 */

import { computed } from 'vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PStatusPill from '@/components/atoms/PStatusPill.vue'
import PFindingRowMenu from './PFindingRowMenu.vue'
import type { Finding } from '@/types'
import { sortFindings } from '@/utils/findingView'
import { maskUrl } from '@/utils/secrets'
import { fmtRel } from '@/utils/time'

interface Props {
  findings:  Finding[]
  activeId?: number | null
  selected?: Set<number>
}

const props = withDefaults(defineProps<Props>(), {
  activeId: null,
  selected: () => new Set<number>(),
})

const emit = defineEmits<{
  select: [finding: Finding]
  pick:   [finding: Finding, order: number[], shift: boolean]
}>()

function click(finding: Finding, event: MouseEvent): void {
  if (event.ctrlKey || event.metaKey || event.shiftKey) {
    emit('pick', finding, rows.value.map((row) => row.id), event.shiftKey)

    return
  }

  emit('select', finding)
}

const rows = computed<Finding[]>(() => sortFindings(props.findings))
</script>

<template>
  <div class="p-findings-table" role="table" aria-label="Findings">
    <div class="p-findings-table__head" role="row">
      <span role="columnheader">Severity</span>
      <span role="columnheader">Finding</span>
      <span role="columnheader" class="is-status">Status</span>
      <span role="columnheader" class="is-extra">CWE</span>
      <span role="columnheader" class="is-extra">Signature</span>
      <span role="columnheader" class="is-end">Age</span>
    </div>

    <TransitionGroup name="p-findings-row" tag="div">
      <PFindingRowMenu v-for="finding in rows" :key="finding.id" v-slot="{ onKey }" :finding="finding" :height="54" @open="emit('select', finding)">
        <button
          type="button"
          role="row"
          class="p-findings-table__row"
          :class="{ 'is-active': finding.id === activeId, 'is-picked': selected.has(finding.id) }"
          :aria-selected="selected.size ? selected.has(finding.id) : undefined"
          @click="click(finding, $event)"
          @keydown="onKey"
        >
          <span role="cell"><PSeverityBadge :level="finding.severity" /></span>
          <span role="cell" class="p-findings-table__title">
            <strong>{{ finding.title }}</strong>
            <small>{{ finding.affected_url ? maskUrl(finding.affected_url) : finding.target_identifier || '—' }}</small>
          </span>
          <span role="cell" class="is-status"><PStatusPill :status="finding.status" /></span>
          <span role="cell" class="p-findings-table__mono is-extra">{{ finding.cwe_id || '—' }}</span>
          <span role="cell" class="p-findings-table__mono is-extra">{{ finding.signature_id || 'manual' }}</span>
          <span role="cell" class="p-findings-table__mono is-end">{{ fmtRel(finding.created_at) }}</span>
        </button>
      </PFindingRowMenu>
    </TransitionGroup>
  </div>
</template>

<style scoped>
.p-findings-table {
  --columns: 88px minmax(0, 1fr) 96px 72px 96px 64px;
  container-type: inline-size;
}

.p-findings-table__head,
.p-findings-table__row {
  display: grid;
  grid-template-columns: var(--columns);
  align-items: center;
  gap: 14px;
  padding: 0 10px;
}

.p-findings-table__head {
  position: sticky;
  top: 0;
  z-index: 1;
  height: 36px;
  background: var(--surface);
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-findings-table__row.is-picked {
  background: var(--accent-soft);
}

.p-findings-table__row {
  position: relative;
  width: 100%;
  min-height: 54px;
  text-align: left;
  border-radius: var(--r-2);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-findings-table__row:hover {
  background: var(--hover);
}

.p-findings-table__row.is-active {
  background: var(--active);
}

.p-findings-table__title {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.p-findings-table__title strong {
  font-size: 13px;
  font-weight: 500;
  color: var(--fg);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-findings-table__title small {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-subtle);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-findings-table__mono {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-subtle);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.is-end {
  text-align: right;
}

@container (max-width: 700px) {
  .p-findings-table__head,
  .p-findings-table__row {
    grid-template-columns: 80px minmax(0, 1fr) 88px 60px;
  }

  .is-extra {
    display: none;
  }
}

@container (max-width: 460px) {
  .p-findings-table__head,
  .p-findings-table__row {
    grid-template-columns: 76px minmax(0, 1fr) 56px;
    gap: 10px;
  }

  .is-status {
    display: none;
  }
}

.p-findings-row-enter-active,
.p-findings-row-leave-active {
  transition: opacity var(--dur) var(--ease);
}

.p-findings-row-enter-from,
.p-findings-row-leave-to {
  opacity: 0;
}
</style>
