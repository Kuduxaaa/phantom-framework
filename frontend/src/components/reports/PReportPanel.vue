<script setup lang="ts">
/**
 * Side panel of the open report, in four tabs: Validation (errors and
 * warnings, each leading to its fix), Comments (on the open section, or
 * the whole report), Files (workspace files attached as evidence, fixed
 * while the report is final) and Details (who it is for, branding). Arrow keys
 * move between tabs. The width is dragged from its left edge and
 * remembered.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PAttachedFiles from '@/components/files/PAttachedFiles.vue'
import PResizeHandle from '@/components/atoms/PResizeHandle.vue'
import type { Report, ReportSection } from '@/api/reportTypes'
import { useResizable } from '@/composables/useResizable'
import { useReportReviewStore } from '@/stores/reportReview'
import type { PanelTab } from '@/utils/reports/kinds'
import type { IssueTarget } from '@/utils/reports/validation'
import PReportComments from './PReportComments.vue'
import PReportDetails from './PReportDetails.vue'
import PReportValidation from './PReportValidation.vue'

interface Props {
  report:  Report
  section: ReportSection | null
}

defineProps<Props>()

const tab = defineModel<PanelTab>('tab', { required: true })

const emit = defineEmits<{ go: [target: IssueTarget]; close: [] }>()

const review = useReportReviewStore()
const size = useResizable('report-panel', { initial: 460, min: 340, max: 680 })

const open = computed<number>(() => review.comments.filter((comment) => !comment.resolved).length)

const TABS = computed(() => [
  { id: 'validation' as const, label: 'Validation', count: review.validation ? review.validation.errors.length || review.validation.warnings.length : 0, tone: review.validation?.errors.length ? 'error' : 'warning' },
  { id: 'comments' as const,   label: 'Comments',   count: open.value, tone: 'neutral' },
  { id: 'files' as const,      label: 'Files',      count: 0, tone: 'neutral' },
  { id: 'details' as const,    label: 'Details',    count: 0, tone: 'neutral' },
])

function move(delta: number): void {
  const ids = TABS.value.map((item) => item.id)

  tab.value = ids[(ids.indexOf(tab.value) + delta + ids.length) % ids.length]!
  document.getElementById(`p-report-tab-${tab.value}`)?.focus()
}
</script>

<template>
  <aside class="p-panel" :class="{ 'is-dragging': size.dragging.value }" :style="{ width: `${size.width.value}px` }" aria-label="Review">
    <PResizeHandle :panel="size" edge="start" label="Resize review panel" />

    <div class="p-panel__tabs" role="tablist" aria-label="Review" @keydown.right.prevent="move(1)" @keydown.left.prevent="move(-1)">
      <button
        v-for="item in TABS"
        :id="`p-report-tab-${item.id}`"
        :key="item.id"
        type="button"
        role="tab"
        :aria-selected="tab === item.id"
        :aria-controls="`p-report-pane-${item.id}`"
        :tabindex="tab === item.id ? 0 : -1"
        :class="{ 'is-on': tab === item.id }"
        @click="tab = item.id"
      >
        {{ item.label }}
        <span v-if="item.count" class="p-panel__count" :class="`is-${item.tone}`">{{ item.count }}</span>
      </button>

      <button type="button" class="p-panel__close" aria-label="Close panel" title="Close" @click="emit('close')">
        <PIcon name="close" :size="13" />
      </button>
    </div>

    <div :id="`p-report-pane-${tab}`" class="p-panel__pane" role="tabpanel" :aria-labelledby="`p-report-tab-${tab}`">
      <PReportValidation v-if="tab === 'validation'" :report="report" @go="(target) => emit('go', target)" />
      <PReportComments v-else-if="tab === 'comments'" :report="report" :section="section" />
      <PAttachedFiles v-else-if="tab === 'files'" kind="report" :object-id="report.id" :editable="report.status !== 'final'" />
      <PReportDetails v-else :report="report" />
    </div>
  </aside>
</template>

<style scoped src="./panel.css"></style>
