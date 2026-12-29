<script setup lang="ts">
/**
 * The report's status as a menu holding its next move: Send to review
 * (draft), Finalize or Back to draft (in review), Reopen (final).
 *
 * Finalizing validates first and always confirms: it locks the report
 * and stores a final snapshot. With blocking errors the dialog lists
 * them; "Finalize anyway" needs a second, explicit click.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { ApiError } from '@/api/http'
import type { Report, ReportIssue, ReportStatus } from '@/api/reportTypes'
import { useReportReviewStore } from '@/stores/reportReview'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'
import { STATUS_LABELS } from '@/utils/reports/kinds'
import { refusalErrors, type IssueTarget } from '@/utils/reports/validation'
import PReportConfirm from './PReportConfirm.vue'

interface Props {
  report: Report
  flush:  () => Promise<void>
}

const props = defineProps<Props>()

const emit = defineEmits<{ go: [target: IssueTarget] }>()

const reports = useReportsStore()
const review = useReportReviewStore()
const ui = useUiStore()

const HINTS: Record<ReportStatus, string> = {
  draft:     'Still being written.',
  in_review: 'Being read before it goes out. Finalize locks it and keeps this exact version.',
  final:     'Locked. It can be read, exported and commented on.',
}

const busy = ref<boolean>(false)
const confirming = ref<boolean>(false)
const errors = ref<ReportIssue[]>([])
const insisting = ref<boolean>(false)

const nextSnapshot = computed<number>(() => props.report.snapshot_count + 1)

async function move(status: ReportStatus, force = false): Promise<void> {
  busy.value = true

  try {
    await props.flush()
    const report = await reports.setStatus(status, force)

    confirming.value = false
    ui.notify(status === 'final' ? `Finalized and locked; snapshot ${report.snapshot_count} stored` : status === 'in_review' ? 'Submitted for review' : 'Reopened as a draft')
  } catch (failure) {
    const refused = failure instanceof ApiError && failure.status === 409 ? refusalErrors(failure.details) : null

    if (refused) {
      errors.value = refused
      insisting.value = false
      confirming.value = true
    } else {
      ui.fail(failure)
    }
  } finally {
    busy.value = false
  }
}

async function finalize(): Promise<void> {
  busy.value = true
  await props.flush().catch(() => undefined)

  const result = await review.validate()

  busy.value = false
  errors.value = result?.errors ?? []
  insisting.value = false
  confirming.value = true
}
</script>

<template>
  <div class="p-report-status">
    <DropdownMenu>
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-report-status__pick" :class="`is-${report.status}`" :disabled="busy">
          <PIcon v-if="report.locked" name="lock" :size="12" />
          {{ STATUS_LABELS[report.status] }}
          <PIcon name="chevron-down" :size="12" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" :side-offset="6" class="w-72">
        <DropdownMenuItem v-if="report.status === 'draft'" @select="move('in_review')">Send to review</DropdownMenuItem>
        <template v-if="report.status === 'in_review'">
          <DropdownMenuItem @select="finalize">Finalize…</DropdownMenuItem>
          <DropdownMenuItem @select="move('draft')">Back to draft</DropdownMenuItem>
        </template>
        <DropdownMenuItem v-if="report.status === 'final'" @select="move('draft')">Reopen as a draft</DropdownMenuItem>
        <p class="p-report-status__hint">{{ HINTS[report.status] }}</p>
      </DropdownMenuContent>
    </DropdownMenu>

    <PReportConfirm
      v-model:open="confirming"
      :title="errors.length ? `${errors.length} blocking ${errors.length === 1 ? 'problem' : 'problems'}` : 'Finalize this report?'"
      :description="errors.length
        ? 'A final report should not carry these. Fix them first, or finalize anyway: the snapshot records the report as it is.'
        : `The report is locked until it is reopened, and snapshot ${nextSnapshot} keeps this exact version.`"
      :issues="errors"
      @go="(target) => emit('go', target)"
    >
      <template #actions>
        <template v-if="errors.length">
          <PButton v-if="!insisting" variant="ghost" size="md" @click="insisting = true">Finalize anyway…</PButton>
          <PButton v-else variant="ghost" size="md" class="p-report-status__danger" :disabled="busy" @click="move('final', true)">
            Finalize with {{ errors.length }} {{ errors.length === 1 ? 'error' : 'errors' }}
          </PButton>
          <PButton variant="primary" size="md" @click="confirming = false">Fix first</PButton>
        </template>

        <template v-else>
          <PButton variant="ghost" size="md" @click="confirming = false">Cancel</PButton>
          <PButton variant="accent" size="md" :disabled="busy" @click="move('final')">Finalize and lock</PButton>
        </template>
      </template>
    </PReportConfirm>
  </div>
</template>

<style scoped>
.p-report-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.p-report-status__pick {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-report-status__pick:hover,
.p-report-status__pick[data-state='open'] {
  background: var(--hover);
}

.p-report-status__pick:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-report-status__pick :deep(svg) {
  color: var(--fg-faint);
}

.p-report-status__hint {
  margin: 0;
  padding: 6px 8px;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-report-status__danger {
  color: var(--err) !important;
}
</style>
