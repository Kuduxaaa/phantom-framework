<script setup lang="ts">
/**
 * Findings grouped by weakness: a heading in the colour of its severity
 * with its name, CWE, the site when every place is on it and the number
 * of places, which folds, and a row for each place with what happened
 * there, its status and age. A long group shows its first places, and
 * the rest on request or when one of them is inspected. A row opens the inspector; the
 * inspected row is marked. Ctrl/Cmd+click toggles a row into the bulk
 * selection and Shift+click selects a range (`pick`). Right click (or
 * Shift+F10) opens the row's menu (`PFindingRowMenu`); Delete asks to
 * delete it in the row.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PUnfold from '@/components/molecules/PUnfold.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PStatusPill from '@/components/atoms/PStatusPill.vue'
import PFindingRowMenu from './PFindingRowMenu.vue'
import { t, tn } from '@/i18n'
import type { Finding, Severity } from '@/types'
import { findingDetail, findingPlace, groupFindings, sharedOrigin, shownPlaces } from '@/utils/findingGroups'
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

const folded = ref<Set<string>>(new Set())
const whole = ref<Set<string>>(new Set())

const groups = computed(() => groupFindings(props.findings).map((group) => ({
  ...group,
  origin: sharedOrigin(group),
  open:   !folded.value.has(group.key),
  shown:  shownPlaces(group, whole.value.has(group.key)),
  long:   shownPlaces(group, false).length < group.findings.length,
})))

/**
 * The rows on screen in order, which a Shift selection runs over.
 */
const rows = computed<Finding[]>(() => groups.value.flatMap((group) => (group.open ? group.shown : [])))

function toggled(set: Set<string>, key: string): Set<string> {
  const next = new Set(set)

  if (!next.delete(key)) {
    next.add(key)
  }

  return next
}

function about(severity: Severity, cwe: string | null): string {
  return [t(`menus.enums.${severity.toLowerCase() as Lowercase<Severity>}`), cwe].filter(Boolean).join(' · ')
}

watch(() => groups.value.find((group) => group.findings.some((finding) => finding.id === props.activeId))?.key, (key) => {
  if (key && !rows.value.some((row) => row.id === props.activeId)) {
    whole.value = new Set(whole.value).add(key)
  }
}, { immediate: true })
</script>

<template>
  <div class="p-findings-table">
    <section v-for="group in groups" :key="group.key" class="p-fgroup" :class="{ 'is-one-site': group.origin }" :style="{ '--tone': `var(--sev-${group.severity.toLowerCase()})` }" :aria-label="group.name">
      <button type="button" class="p-fgroup__head" :aria-expanded="group.open" @click="folded = toggled(folded, group.key)">
        <PSeverityMark :level="group.severity" />
        <h2>{{ group.name }}</h2>
        <span class="p-fgroup__about">{{ about(group.severity, group.cwe) }}</span>
        <span v-if="group.origin" class="p-fgroup__origin">{{ group.origin }}</span>
        <span class="p-fgroup__count">{{ tn('findings.list.places', group.findings.length) }}</span>
        <PIcon name="chevron-right" :size="12" />
      </button>

      <PUnfold :open="group.open">
        <TransitionGroup name="p-findings-row" tag="div">
          <PFindingRowMenu v-for="finding in group.shown" :key="finding.id" v-slot="{ onKey }" :finding="finding" :height="40" @open="emit('select', finding)">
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
              <span v-if="!group.origin" class="p-findings-table__quiet is-origin">{{ findingPlace(finding).origin }}</span>
              <span class="is-status"><PStatusPill :status="finding.status" /></span>
              <span class="p-findings-table__quiet is-end">{{ shortAge(finding.created_at) }}</span>
            </button>
          </PFindingRowMenu>
        </TransitionGroup>

        <button v-if="group.long" type="button" class="p-fgroup__more" :aria-expanded="whole.has(group.key)" @click="whole = toggled(whole, group.key)">
          {{ whole.has(group.key) ? t('findings.list.fewer') : tn('findings.list.more', group.findings.length - group.shown.length) }}
        </button>
      </PUnfold>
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
  background: linear-gradient(90deg, color-mix(in srgb, var(--tone) 9%, transparent), color-mix(in srgb, var(--fg) 2.5%, transparent) 45%);
  text-align: left;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-fgroup__head:hover {
  background-color: var(--hover);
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

.p-fgroup__origin {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-fgroup__more {
  width: 100%;
  min-height: 38px;
  padding: 0 34px;
  border-top: 1px solid var(--line-soft);
  text-align: left;
  font-size: 13px;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-fgroup__more:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-fgroup :is(.p-fgroup__head, .p-fgroup__more, .p-findings-table__row):focus-visible {
  outline-offset: -2px;
}

.p-fgroup__count {
  margin-left: auto;
  font-variant-numeric: tabular-nums;
}

.p-fgroup__head svg:last-child {
  flex-shrink: 0;
  transition: transform var(--dur) var(--ease-out);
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

.is-one-site .p-findings-table__row {
  grid-template-columns: minmax(0, 1.3fr) minmax(0, 1.2fr) 96px 40px;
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

  .is-one-site .p-findings-table__row {
    grid-template-columns: minmax(0, 1fr) 92px 40px;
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

  .is-one-site .p-findings-table__row {
    grid-template-columns: minmax(0, 1fr) auto 32px;
  }

  .is-one-site .is-end {
    grid-row: auto;
    grid-column: auto;
  }

  .p-fgroup__more {
    padding: 0 14px;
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

  .p-fgroup__about {
    display: none;
  }

  .is-one-site .p-fgroup__head {
    flex-wrap: wrap;
    row-gap: 2px;
    padding-block: 10px;
  }

  .is-one-site h2 {
    flex: 1;
  }

  .p-fgroup__origin {
    order: 1;
    flex-basis: 100%;
    padding-left: 24px;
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
