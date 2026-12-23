<script setup lang="ts">
/**
 * The bar over an open report: back to the list, the status with its
 * next move, how much is left to finish (opens the side panel), Preview
 * with its Technical / Executive view, and Export. Writing with the
 * agent, details, comments, files, saved versions and delete are in the
 * ⋯ menu. The title is written in the document itself.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator, DropdownMenuShortcut } from '@/components/ui/dropdown-menu'
import type { Report, ReportView } from '@/api/reportTypes'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { useReportReviewStore } from '@/stores/reportReview'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'
import { draftReportDraft } from '@/utils/agent/researchTasks'
import { VIEW_OPTIONS, type PanelTab } from '@/utils/reports/kinds'
import type { IssueTarget } from '@/utils/reports/validation'
import PReportConfirm from './PReportConfirm.vue'
import PReportExport from './PReportExport.vue'
import PReportStatus from './PReportStatus.vue'

interface Props {
  report: Report
  view:   ReportView
  panel:  boolean
  flush:  () => Promise<void>
}

const props = defineProps<Props>()

const agent = useAttachToAgent()

const mode = defineModel<'edit' | 'preview'>('mode', { required: true })

const emit = defineEmits<{ view: [view: ReportView]; panel: [tab: PanelTab | null]; snapshots: []; close: []; go: [target: IssueTarget] }>()

const reports = useReportsStore()
const review = useReportReviewStore()
const ui = useUiStore()

const deleting = ref<boolean>(false)

/**
 * How much is left before the report can go out.
 */
const check = computed(() => {
  const result = review.validation

  if (!result) {
    return { tone: 'idle', label: review.validating ? 'Checking…' : 'Check' }
  }

  const left = result.errors.length + result.warnings.length

  return left ? { tone: result.errors.length ? 'error' : 'warning', label: `${left} to finish` } : { tone: 'ok', label: 'Ready' }
})

function validate(): void {
  if (props.panel) {
    emit('panel', null)

    return
  }

  void review.validate()
  emit('panel', 'validation')
}

async function remove(): Promise<void> {
  deleting.value = false

  try {
    await reports.remove(props.report.id)
    ui.notify('Report deleted')
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <header class="p-report-head" :class="{ 'is-preview': mode === 'preview' }">
    <button type="button" class="p-report-head__back" @click="emit('close')"><PIcon name="chevron-left" :size="15" /><span>Reports</span></button>

    <PReportStatus class="p-report-head__status" :report="report" :flush="flush" @go="(target) => emit('go', target)" />

    <span class="p-report-head__space" />

    <PSegmented v-if="mode === 'preview'" :model-value="view" :options="VIEW_OPTIONS" label="View" @update:model-value="(next) => emit('view', next)" />

    <button v-else type="button" class="p-report-head__check" :class="`is-${check.tone}`" :aria-busy="review.validating" :aria-pressed="panel" title="What is still missing" @click="validate">
      <span class="p-report-head__mark" />
      {{ check.label }}
    </button>

    <button type="button" class="p-report-head__mode" :aria-pressed="mode === 'preview'" @click="mode = mode === 'edit' ? 'preview' : 'edit'">{{ mode === 'edit' ? 'Preview' : 'Edit' }}</button>

    <PMoreMenu label="Report actions">
      <DropdownMenuItem @select="agent.start(draftReportDraft(report))"><PIcon name="agent" :size="14" />Write it with the agent</DropdownMenuItem>
      <DropdownMenuItem @select="emit('panel', 'details')"><PIcon name="edit" :size="14" />Details and branding</DropdownMenuItem>
      <DropdownMenuItem @select="emit('panel', 'comments')"><PIcon name="comment" :size="14" />Comments</DropdownMenuItem>
      <DropdownMenuItem @select="emit('panel', 'files')"><PIcon name="file" :size="14" />Attached files</DropdownMenuItem>
      <DropdownMenuItem @select="emit('snapshots')"><PIcon name="clock" :size="14" />Saved versions<DropdownMenuShortcut v-if="report.snapshot_count">{{ report.snapshot_count }}</DropdownMenuShortcut></DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem variant="destructive" @select="deleting = true"><PIcon name="trash" :size="14" />Delete…</DropdownMenuItem>
    </PMoreMenu>

    <PReportExport :report="report" :view="view" :flush="flush" @go="(target) => emit('go', target)" />

    <PReportConfirm
      v-model:open="deleting"
      :title="`Delete “${report.title}”?`"
      :description="`Its ${report.section_count} sections, comments and ${report.snapshot_count} snapshots are deleted too. Findings, requests and notes are not touched.`"
    >
      <template #actions>
        <PButton variant="ghost" size="md" @click="deleting = false">Keep</PButton>
        <button type="button" class="p-report-head__danger" @click="remove">Delete report</button>
      </template>
    </PReportConfirm>
  </header>
</template>

<style scoped src="./report-header.css"></style>
