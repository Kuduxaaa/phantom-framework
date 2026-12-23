<script setup lang="ts">
/**
 * The open report as one document: its title and who it is for, then
 * every section in order, all written in place. A quiet contents list on
 * the left follows the scroll and jumps to a section; Preview shows the
 * finished page instead. The side panel (what is left to finish,
 * comments, files, details) opens on the right. `?section=` scrolls to a
 * section (an agent's `ui_open` of a report section).
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useIntersectionObserver, useLocalStorage } from '@vueuse/core'
import type { Report, ReportView, SectionKind } from '@/api/reportTypes'
import { useContextPart } from '@/composables/useWorkspaceContext'
import { useReportReviewStore } from '@/stores/reportReview'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'
import type { SectionAction } from '@/utils/menus/report'
import type { PanelTab } from '@/utils/reports/kinds'
import { issuesBySection, type IssueTarget } from '@/utils/reports/validation'
import PReportAddSection from './PReportAddSection.vue'
import PReportHeader from './PReportHeader.vue'
import PReportOutline from './PReportOutline.vue'
import PReportPanel from './PReportPanel.vue'
import PReportPreview from './PReportPreview.vue'
import PReportSection from './PReportSection.vue'
import PReportSnapshots from './PReportSnapshots.vue'
import PReportTitle from './PReportTitle.vue'

interface Props {
  report: Report
}

const props = defineProps<Props>()

const emit = defineEmits<{ close: [] }>()

const reports = useReportsStore()
const review = useReportReviewStore()
const ui = useUiStore()
const route = useRoute()

const selectedId = ref<number | null>(props.report.sections[0]?.id ?? null)
const mode = ref<'edit' | 'preview'>('edit')
const view = ref<ReportView>(props.report.audience)
const snapshotsOpen = ref<boolean>(false)
const page = ref<HTMLElement | null>(null)
const parts = ref<HTMLElement[]>([])
const editors = ref<InstanceType<typeof PReportSection>[]>([])
const outline = ref<InstanceType<typeof PReportOutline> | null>(null)

const panel = ref<boolean>(false)
const tab = useLocalStorage<PanelTab>('phantom.reports.tab', 'validation')

const section = computed(() => props.report.sections.find((item) => item.id === selectedId.value) ?? null)
const issues = computed(() => issuesBySection(review.validation))
const visible = new Set<number>()

let jumping = 0

useContextPart('reports.section', () => (section.value
  ? { open: [{ kind: 'report_section', id: section.value.id }], state: { section: section.value.kind, mode: mode.value } }
  : { state: { mode: mode.value } }))

/**
 * The first section in the upper part of the page is the one being read.
 */
useIntersectionObserver(parts, (entries) => {
  for (const entry of entries) {
    const id = Number((entry.target as HTMLElement).dataset.part)

    entry.isIntersecting ? visible.add(id) : visible.delete(id)
  }

  const first = props.report.sections.find((item) => visible.has(item.id))

  if (first && Date.now() > jumping) {
    selectedId.value = first.id
  }
}, { root: page, rootMargin: '0px 0px -60% 0px' })

watch(() => props.report.sections.map((item) => item.id).join(','), () => {
  visible.forEach((id) => !props.report.sections.some((item) => item.id === id) && visible.delete(id))

  if (!section.value) {
    selectedId.value = props.report.sections[0]?.id ?? null
  }
})

watch(() => props.report.audience, (audience) => (view.value = audience))

async function flush(): Promise<void> {
  await Promise.all(editors.value.map((editor) => editor.flush()))
}

/**
 * Scroll the document to a section.
 */
async function select(id: number, smooth = true): Promise<void> {
  mode.value = 'edit'
  selectedId.value = id
  jumping = Date.now() + 700
  await nextTick()

  const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches

  page.value?.querySelector(`[data-part="${id}"]`)?.scrollIntoView({ block: 'start', behavior: smooth && !still ? 'smooth' : 'auto' })
}

function openRequested(smooth: boolean): void {
  const id = Number(route.query.section)

  if (props.report.sections.some((item) => item.id === id)) {
    void select(id, smooth)
  }
}

onMounted(() => openRequested(false))
watch(() => route.query.section, () => openRequested(true))

function setView(next: ReportView): void {
  view.value = next

  if (!props.report.locked && next !== props.report.audience) {
    reports.update({ audience: next }).catch(ui.fail)
  }
}

async function setMode(next: 'edit' | 'preview'): Promise<void> {
  await flush()
  mode.value = next
}

function openPanel(next: PanelTab): void {
  tab.value = next
  panel.value = true
}

function add(kind: SectionKind, findingId?: number): void {
  selectedId.value = props.report.sections.at(-1)?.id ?? null
  void outline.value?.add(kind, findingId)
}

/**
 * Follow a validation issue to where it is fixed.
 */
function go(target: IssueTarget): void {
  if (!target) {
    return
  }

  if (target.type === 'section') {
    void select(target.id)
  } else if (target.type === 'details') {
    openPanel('details')
  } else if (target.type === 'comments') {
    openPanel('comments')
  } else {
    void outline.value?.add(target.kind as SectionKind)
  }
}

defineExpose({ flush })
</script>

<template>
  <div class="p-studio">
    <PReportHeader
      :mode="mode"
      :report="report"
      :view="view"
      :panel="panel"
      :flush="flush"
      @update:mode="setMode"
      @view="setView"
      @panel="(next) => (next ? openPanel(next) : (panel = false))"
      @snapshots="snapshotsOpen = true"
      @close="emit('close')"
      @go="go"
    />

    <div class="p-studio__body" :class="{ 'has-panel': panel, 'is-preview': mode === 'preview' }">
      <PReportOutline v-show="mode === 'edit'" ref="outline" :report="report" :selected="selectedId" :issues="issues" :view="view" @select="select" />

      <PReportPreview v-if="mode === 'preview'" :report="report" :view="view" />

      <div v-else ref="page" class="p-studio__page">
        <div class="p-studio__doc">
          <PReportTitle :report="report" @details="openPanel('details')" />

          <div v-for="(item, index) in report.sections" :key="item.id" ref="parts" :data-part="item.id" class="p-studio__part">
            <PReportSection
              ref="editors"
              :report="report"
              :section="item"
              :issues="issues.get(item.id)"
              :first="index === 0"
              :last="index === report.sections.length - 1"
              @run="(action: SectionAction) => outline?.run(item.id, action)"
            />
          </div>

          <PReportAddSection v-if="!report.locked" wide :report="report" @add="add" />
        </div>
      </div>

      <PReportPanel v-if="panel" v-model:tab="tab" :report="report" :section="mode === 'edit' ? section : null" @go="go" @close="panel = false" />
    </div>

    <PReportSnapshots v-model:open="snapshotsOpen" :report="report" :view="view" />
  </div>
</template>

<style scoped>
.p-studio {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-studio__body {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: 220px minmax(0, 1fr);
}

.p-studio__body.has-panel {
  grid-template-columns: 220px minmax(0, 1fr) auto;
}

.p-studio__body.is-preview {
  grid-template-columns: minmax(0, 1fr);
}

.p-studio__body.is-preview.has-panel {
  grid-template-columns: minmax(0, 1fr) auto;
}

.p-studio__page {
  min-width: 0;
  overflow: auto;
}

.p-studio__doc {
  display: flex;
  flex-direction: column;
  gap: 44px;
  max-width: 780px;
  margin: 0 auto;
  padding: 28px 40px 30vh;
}

.p-studio__part {
  scroll-margin-top: 24px;
}

@media (max-width: 1080px) {
  .p-studio__body {
    grid-template-columns: minmax(0, 1fr);
  }

  .p-studio__body.has-panel {
    grid-template-columns: minmax(0, 1fr) auto;
  }

  .p-studio__body > :deep(.p-outline) {
    display: none;
  }
}

@media (max-width: 899.98px) {
  .p-studio__body.has-panel,
  .p-studio__body.is-preview.has-panel {
    grid-template-columns: minmax(0, 1fr);
  }

  .p-studio__body.has-panel > :last-child {
    position: fixed;
    inset: 0 0 0 auto;
    z-index: 46;
    width: min(380px, 100vw) !important;
    background: var(--surface);
    box-shadow: -24px 0 80px var(--shade-6);
  }
}

@media (max-width: 639.98px) {
  .p-studio__doc {
    gap: 36px;
    padding: 16px 16px 30vh;
  }
}
</style>
