<script setup lang="ts">
/**
 * Findings, to triage: the vault's findings grouped by weakness, most
 * severe first, with search and filters over them, and the inspector
 * docked on the right.
 * Ctrl/Shift+click selects findings for bulk status or
 * severity changes. Export downloads the findings currently shown as JSON.
 */

import PTableStatus from '@/components/table/PTableStatus.vue'
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PFindingInspector from '@/components/findings/PFindingInspector.vue'
import PObservations from '@/components/findings/PObservations.vue'
import PFindingsBulkBar from '@/components/findings/PFindingsBulkBar.vue'
import PFindingDuplicates from '@/components/findings/PFindingDuplicates.vue'
import PFindingImport from '@/components/findings/PFindingImport.vue'
import { useExportReviewStore } from '@/stores/exportReview'
import { exportQuery } from '@/utils/findingExport'
import { useFindingTransfer } from '@/composables/useFindingTransfer'
import { findingsApi } from '@/api/resources'
import type { DuplicateGroup } from '@/api/types'
import PFindingsFilters, { type FilterOption } from '@/components/findings/PFindingsFilters.vue'
import PFindingsHeader from '@/components/findings/PFindingsHeader.vue'
import PFindingsTable from '@/components/findings/PFindingsTable.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { useAgentPanel } from '@/composables/usePanels'
import { useViewport } from '@/composables/useViewport'
import { useContextPart } from '@/composables/useWorkspaceContext'
import { useFindingsStore } from '@/stores/findings'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import type { Finding, FindingStatus, Severity } from '@/types'
import { clicked, emptySelection, visibleOnly, type SelectionState } from '@/utils/findingSelection'
import { searchFindings } from '@/utils/findingView'
import { ALL, assigneeCounts, assigneeNames, assigneeOptions, matchesAssignee } from '@/utils/findingAssignees'
import { titledItem } from '@/utils/agent/contextParts'

const { narrow, wide } = useViewport()

const SEV_OPTIONS = ['all', 'critical', 'high', 'medium', 'low', 'info'] as const

const STATUS_OPTIONS = ['all', 'suspected', 'new', 'reopened', 'triaging', 'validated', 'reported', 'accepted', 'resolved', 'duplicate', 'false_positive', 'wont_fix'] as const

const findings = useFindingsStore()
const targets = useTargetsStore()
const vaults = useVaultsStore()
const ui = useUiStore()

const agentPanel = useAgentPanel()
const route = useRoute()

/**
 * A notification links to one finding (`/findings?finding=12`).
 */
watch(() => [Number(route.query.finding), findings.items.length] as const, ([id], before) => {
  if (id && id !== findings.inspectedId && (before === undefined || before[0] !== id || !before[1]) && findings.items.some((item) => item.id === id)) {
    findings.inspect(id)
  }
}, { immediate: true })

/**
 * No room for the list, the finding and the agent side by side: the
 * finding takes the list's place until it is closed.
 */
const crowded = computed<boolean>(() => !wide.value && !narrow.value && Boolean(findings.inspectedId) && !agentPanel.collapsed.value)

const picked = ref<SelectionState>(emptySelection())
const duplicateGroups = ref<DuplicateGroup[]>([])
const duplicatesOpen = ref<boolean>(false)
const importOpen = ref<boolean>(false)
const reviews = useExportReviewStore()
const transfer = useFindingTransfer(() => ({ severity: sev.value, status: status.value, assignee: assignee.value, search: query.value }))

/**
 * Duplicate candidates of the vault, refreshed whenever the findings
 * change.
 */
async function loadDuplicates(): Promise<void> {
  const vaultId = vaults.activeId

  duplicateGroups.value = vaultId === null ? [] : await findingsApi.duplicates(vaultId).catch(() => [])
}

watch(() => findings.items.map((item) => `${item.id}:${item.updated_at?.getTime() ?? 0}:${item.is_duplicate}`).join(','), () => void loadDuplicates(), { immediate: true })
const bulkBusy = ref<boolean>(false)

/**
 * Apply one status, severity or assignee to every selected finding that is still
 * shown, in one request.
 */
async function bulk(change: { status?: FindingStatus; severity?: Severity; assignee?: string | null }): Promise<void> {
  const ids = [...visibleOnly(picked.value, filtered.value.map((item) => item.id)).ids]

  if (!ids.length) {
    return
  }

  bulkBusy.value = true

  try {
    const updated = await findings.batch(ids, change)

    ui.notify(`Updated ${updated} ${updated === 1 ? 'finding' : 'findings'}`)
    picked.value = emptySelection()
  } catch (error) {
    ui.fail(error)
  } finally {
    bulkBusy.value = false
  }
}

const sev = ref<string>('all')
const status = ref<string>('all')
const query = ref<string>('')
const assignee = ref<string>(ALL)

const names = computed<string[]>(() => assigneeNames(findings.items))
const assigneeKeys = computed<string[]>(() => assigneeOptions(findings.items))
const assigneeTally = computed(() => assigneeCounts(findings.items, assigneeKeys.value))

const filtered = computed<Finding[]>(() =>
  searchFindings(findings.items, query.value).filter((finding) =>
    (sev.value === 'all' || finding.severity.toLowerCase() === sev.value)
    && (status.value === 'all' || finding.status.toLowerCase() === status.value)
    && matchesAssignee(finding, assignee.value)),
)

function countBy(field: 'severity' | 'status', keys: readonly string[]): Record<string, number> {
  const counts: Record<string, number> = {}

  for (const key of keys) {
    counts[key] = key === 'all' ? findings.items.length : findings.items.filter((finding) => finding[field].toLowerCase() === key).length
  }

  return counts
}

/**
 * The options that would show something, `all` first where it is asked for.
 */
function options(keys: readonly string[], counts: Record<string, number>, all?: string): FilterOption[] {
  return keys
    .filter((key) => (key === 'all' ? all !== undefined : counts[key]))
    .map((key) => ({ value: key, label: key === 'all' ? all! : (key.charAt(0).toUpperCase() + key.slice(1)).replace(/_/g, ' '), count: counts[key] ?? 0 }))
}

const severityOptions = computed(() => options(SEV_OPTIONS, countBy('severity', SEV_OPTIONS)))
const statusOptions = computed(() => options(STATUS_OPTIONS, countBy('status', STATUS_OPTIONS), 'Any status'))
const assigneeChoices = computed<FilterOption[]>(() => (names.value.length
  ? assigneeKeys.value.map((key) => ({ value: key, label: key === 'all' ? 'Anyone' : key === 'unassigned' ? 'Unassigned' : key, count: assigneeTally.value[key] ?? 0 }))
  : []))

useContextPart('findings', () => {
  const inspected = findings.inspected

  return {
    open:    inspected ? [{ kind: 'finding', id: inspected.id }] : [],
    visible: { items: filtered.value.slice(0, 50).map((item) => titledItem('finding', item.id, item.title, { severity: item.severity, status: item.status })), total: filtered.value.length },
    filters: { severity: sev.value === 'all' ? null : sev.value, status: status.value === 'all' ? null : status.value, search: query.value.trim() || null, assignee: assignee.value === ALL ? null : assignee.value },
    state:   inspected ? { severity: inspected.severity, status: inspected.status } : {},
  }
})

function record(): void {
  ui.open(targets.items.length ? 'finding' : 'target')
}
</script>

<template>
  <PMainPanel v-show="!crowded">
    <div class="p-findings p-page">
      <div class="p-page__head">
        <PFindingsHeader
          :vault-name="vaults.active?.name ?? 'No workspace'"
          :all="findings.items"
          :shown="filtered.length"
          :can-record="Boolean(vaults.active)"
          :duplicates="duplicateGroups.length"
          @duplicates="duplicatesOpen = true"
          :can-reveal="transfer.canReveal.value"
          :exporting="transfer.busy.value"
          @menu="transfer.loadPolicy()"
          @export="(format, reveal) => reviews.request({
            description: `${format.toUpperCase()} of the findings shown, ${reveal ? 'as recorded' : 'with credentials masked'}`,
            reveal,
            noun: ['finding', 'findings'],
            load: () => findingsApi.reviewExport(vaults.activeId ?? 0, exportQuery({ severity: sev, status, assignee, search: query })),
            confirm: () => void transfer.exportAs(format, reveal),
          })"
          @import="importOpen = true"
          @record="record"
        >
          <PFindingsFilters
            v-if="findings.items.length"
            v-model:query="query"
            v-model:severity="sev"
            v-model:status="status"
            v-model:assignee="assignee"
            :severities="severityOptions"
            :statuses="statusOptions"
            :assignees="assigneeChoices"
          />
        </PFindingsHeader>
      </div>

      <div class="p-page__body">
        <PTableStatus
          :loading="findings.loading"
          :count="findings.items.length"
          :error="findings.error"
          :rows="5"
          heading="h1"
          empty-title="No findings yet"
          :empty-hint="targets.items.length
            ? 'Findings appear here as scans match signatures, or record one by hand.'
            : 'Add a target here, then scan it or record a finding by hand.'"
          @retry="findings.load().catch(() => undefined)"
        >
          <template #action>
            <PButton v-if="targets.items.length" variant="accent" @click="ui.open('scan')">
              <template #icon><PIcon name="scan" :size="12" /></template>
              Start a scan
            </PButton>
            <PButton v-else variant="accent" :disabled="!vaults.active" @click="ui.open('target')">
              <template #icon><PIcon name="plus" :size="12" /></template>
              Add a target first
            </PButton>
          </template>

          <PEmptyTorii
            v-if="!filtered.length"
            title="Nothing matches"
            hint="Clear the search or widen the severity, status and assignee filters."
          />

          <div v-else class="p-findings__card">
            <PFindingsBulkBar v-if="picked.ids.size" :count="picked.ids.size" :busy="bulkBusy" :names="names" @assign="(name) => bulk({ assignee: name })" @status="(value) => bulk({ status: value })" @severity="(value) => bulk({ severity: value })" @clear="picked = emptySelection()" />
            <PFindingsTable
              :findings="filtered"
              :active-id="findings.inspectedId"
              :selected="picked.ids"
              @select="(finding) => findings.inspect(finding.id)"
              @pick="(finding, order, shift) => (picked = clicked(picked, finding.id, order, shift))"
            />
          </div>
        </PTableStatus>

        <PObservations v-if="vaults.activeId !== null" :key="vaults.activeId" :vault-id="vaults.activeId" @recorded="(id) => findings.load().then(() => findings.inspect(id)).catch(ui.fail)" />
      </div>
    </div>
  </PMainPanel>

  <PFindingInspector :fill="crowded" />
  <PFindingImport v-model:open="importOpen" :run="transfer.importText" @done="(created) => { ui.notify(`Imported ${created} ${created === 1 ? 'finding' : 'findings'}`); findings.load() }" />
  <PFindingDuplicates v-model:open="duplicatesOpen" :groups="duplicateGroups" @changed="loadDuplicates" />
</template>

<style scoped>
.p-findings {
  --page-width: 1240px;
  min-width: 0;
}

</style>
