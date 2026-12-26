<script setup lang="ts">
/**
 * Findings grouped by weakness: a heading with its severity, name, CWE
 * and number of places, which folds, and a row for each place with what
 * happened there, its status and age. A row opens the inspector; the
 * inspected row is marked. Ctrl/Cmd+click toggles a row into the bulk
 * selection and Shift+click selects a range (`pick`). Right click (or
 * Shift+F10) opens the row's menu (`PFindingRowMenu`); Delete asks to
 * delete it in the row.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PStatusPill from '@/components/atoms/PStatusPill.vue'
import PFindingRowMenu from './PFindingRowMenu.vue'
import type { Finding } from '@/types'
import { findingDetail, findingPlace, groupFindings } from '@/utils/findingGroups'
import { shortAge } from '@/utils/shortAge'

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

const groups = computed(() => groupFindings(props.findings))
const folded = ref<Set<string>>(new Set())

/**
 * The rows on screen in order, which a Shift selection runs over.
 */
const rows = computed<Finding[]>(() => groups.value.flatMap((group) => (folded.value.has(group.key) ? [] : group.findings)))

function fold(key: string): void {
  const next = new Set(folded.value)

  if (!next.delete(key)) {
    next.add(key)
  }

  folded.value = next
}
</script>

<template>
  <div class="p-findings-table">
    <section v-for="group in groups" :key="group.key" class="p-fgroup" :aria-label="group.name">
      <button type="button" class="p-fgroup__head" :aria-expanded="!folded.has(group.key)" @click="fold(group.key)">
        <PSeverityMark :level="group.severity" />
        <h2>{{ group.name }}</h2>
        <span>{{ [group.severity.charAt(0) + group.severity.slice(1).toLowerCase(), group.cwe].filter(Boolean).join(' · ') }}</span>
        <span class="p-fgroup__count">{{ group.findings.length }} {{ group.findings.length === 1 ? 'place' : 'places' }}</span>
        <PIcon name="chevron-right" :size="12" />
      </button>

      <TransitionGroup v-if="!folded.has(group.key)" name="p-findings-row" tag="div">
        <PFindingRowMenu v-for="finding in group.findings" :key="finding.id" v-slot="{ onKey }" :finding="finding" :height="40" @open="emit('select', finding)">
          <button
            type="button"
            class="p-findings-table__row"
            :class="{ 'is-active': finding.id === activeId, 'is-picked': selected.has(finding.id) }"
            :aria-pressed="selected.size ? selected.has(finding.id) : undefined"
            :title="finding.title"
            @click="click(finding, $event)"
            @keydown="onKey"
          >
            <span class="p-findings-table__path">{{ findingPlace(finding).path || '—' }}<small v-if="findingDetail(finding)" class="is-near"> · {{ findingDetail(finding) }}</small></span>
            <span class="p-findings-table__quiet is-extra">{{ findingDetail(finding) }}</span>
            <span class="p-findings-table__quiet is-origin">{{ findingPlace(finding).origin }}</span>
            <span class="is-status"><PStatusPill :status="finding.status" /></span>
            <span class="p-findings-table__quiet is-end">{{ shortAge(finding.created_at) }}</span>
          </button>
        </PFindingRowMenu>
      </TransitionGroup>
    </section>
  </div>
</template>

<style scoped>
.p-findings-table {
  display: flex;
  flex-direction: column;
  gap: 12px;
  container-type: inline-size;
}

.p-fgroup {
  border: 1px solid var(--line-soft);
  border-radius: var(--r-3);
  overflow: hidden;
}

.p-fgroup__head {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: 46px;
  padding: 0 16px;
  background: color-mix(in srgb, var(--fg) 2.5%, transparent);
  text-align: left;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-fgroup__head:hover {
  background: var(--hover);
}

.p-fgroup__head h2 {
  min-width: 0;
  margin: 0;
  overflow: hidden;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-fgroup__head span {
  white-space: nowrap;
}

.p-fgroup__count {
  margin-left: auto;
  font-variant-numeric: tabular-nums;
}

.p-fgroup__head svg:last-child {
  flex-shrink: 0;
  transition: transform var(--dur-fast) var(--ease);
}

.p-fgroup__head[aria-expanded='true'] svg:last-child {
  transform: rotate(90deg);
}

.p-findings-table__row {
  display: grid;
  grid-template-columns: minmax(0, 1.3fr) minmax(0, 1.2fr) minmax(0, 1fr) 96px 40px;
  align-items: center;
  gap: 16px;
  width: 100%;
  min-height: 40px;
  padding: 0 16px 0 34px;
  border-top: 1px solid var(--line-soft);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-findings-table__row:hover {
  background: var(--hover);
}

.p-findings-table__row.is-active {
  background: var(--active);
}

.p-findings-table__row.is-picked {
  background: var(--accent-soft);
}

.p-findings-table__path,
.p-findings-table__quiet {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-findings-table__path {
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg);
}

.p-findings-table__quiet {
  font-size: 12.5px;
  color: var(--fg-subtle);
}

.is-end {
  text-align: right;
}

.is-near {
  display: none;
  font-size: inherit;
  color: var(--fg-faint);
}

@container (max-width: 760px) {
  .is-near {
    display: inline;
  }

  .p-findings-table__row {
    grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr) 92px 40px;
  }

  .is-extra {
    display: none;
  }
}

@container (max-width: 500px) {
  .p-findings-table__row {
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 2px 10px;
    padding: 8px 14px;
  }

  .is-origin {
    grid-row: 2;
  }

  .is-end {
    grid-row: 2;
    grid-column: 2;
  }

  .p-fgroup__head {
    padding: 0 14px;
  }

  .p-fgroup__head h2 + span {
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
