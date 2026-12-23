<script setup lang="ts">
/**
 * The report's table of contents: its sections in order, the one being
 * read marked; a click scrolls to it. Drag a row by its handle to move it
 * (a line shows where it lands), or use Alt+Up/Down on the row; Up/Down
 * move between rows. Including, moving and deleting are in a row's right-click menu.
 * In the executive view the sections it leaves out are faded. Read-only
 * while the report is final.
 */

import { computed, nextTick, ref } from 'vue'
import type { Report, ReportView, SectionKind } from '@/api/reportTypes'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'
import { findingNumbers } from '@/utils/reports/finding'
import { inExecutive } from '@/utils/reports/kinds'
import type { SectionAction } from '@/utils/menus/report'
import { dropIndex, moveBy, moveTo } from '@/utils/reports/sections'
import type { SectionIssues } from '@/utils/reports/validation'
import PReportAddSection from './PReportAddSection.vue'
import PReportOutlineRow from './PReportOutlineRow.vue'

interface Props {
  report:   Report
  selected: number | null
  issues:   Map<number, SectionIssues>
  view:     ReportView
}

const props = defineProps<Props>()

const emit = defineEmits<{ select: [id: number] }>()

const reports = useReportsStore()
const ui = useUiStore()

const list = ref<HTMLElement | null>(null)
const confirming = ref<number | null>(null)
const dragging = ref<number | null>(null)
const drop = ref<{ index: number; after: boolean } | null>(null)

const numbers = computed(() => findingNumbers(props.report.sections))

const ids = computed<number[]>(() => props.report.sections.map((section) => section.id))

async function focusRow(id: number): Promise<void> {
  await nextTick()
  list.value?.querySelector<HTMLElement>(`[data-section="${id}"] [data-outline-row]`)?.focus()
}

function step(id: number, delta: number): void {
  const next = ids.value[ids.value.indexOf(id) + delta]

  if (next !== undefined) {
    void focusRow(next)
  }
}

async function move(id: number, delta: number): Promise<void> {
  const order = moveBy(ids.value, id, delta)

  if (order) {
    await reports.reorder(order)
    void focusRow(id)
  }
}

async function include(id: number, included: boolean): Promise<void> {
  await reports.updateSection(id, { included }).catch(ui.fail)
}

async function refresh(id: number): Promise<void> {
  try {
    await reports.refreshSection(id)
    ui.notify('Refreshed from the finding')
  } catch (failure) {
    ui.fail(failure)
  }
}

async function remove(id: number): Promise<void> {
  const index = ids.value.indexOf(id)

  confirming.value = null

  try {
    await reports.removeSection(id)

    const neighbour = ids.value[Math.min(index, ids.value.length - 1)]

    if (neighbour !== undefined) {
      emit('select', neighbour)
      void focusRow(neighbour)
    }

    ui.notify('Section deleted')
  } catch (failure) {
    ui.fail(failure)
  }
}

/**
 * Add a section after the selected one (or at the end) and open it.
 */
async function add(kind: SectionKind, findingId?: number): Promise<void> {
  const index = props.selected === null ? -1 : ids.value.indexOf(props.selected)

  try {
    const section = await reports.addSection({ kind, finding_id: findingId, position: index >= 0 ? index + 1 : undefined })

    emit('select', section.id)
    void focusRow(section.id)
  } catch (failure) {
    ui.fail(failure)
  }
}

/**
 * Run a section's menu action, from its row or from the document.
 */
function run(id: number, action: SectionAction): void {
  switch (action) {
    case 'include':
    case 'exclude': void include(id, action === 'include'); break
    case 'refresh': void refresh(id); break
    case 'up':      void move(id, -1); break
    case 'down':    void move(id, 1); break
    case 'delete':  void remove(id); break
  }
}

function onDragStart(event: DragEvent, id: number): void {
  if (props.report.locked || !(event.target as HTMLElement).closest('[data-grip], [data-outline-row]')) {
    event.preventDefault()

    return
  }

  dragging.value = id
  event.dataTransfer?.setData('text/plain', `section:${id}`)

  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'move'
  }
}

function onDragOver(event: DragEvent, index: number): void {
  if (dragging.value === null) {
    return
  }

  event.preventDefault()

  const box = (event.currentTarget as HTMLElement).getBoundingClientRect()

  drop.value = { index, after: event.clientY > box.top + box.height / 2 }
}

async function onDrop(): Promise<void> {
  const id = dragging.value
  const target = drop.value

  dragging.value = null
  drop.value = null

  if (id === null || !target) {
    return
  }

  const from = ids.value.indexOf(id)
  const to = dropIndex(from, target.index, target.after)

  if (to !== from) {
    await reports.reorder(moveTo(ids.value, from, to))
  }
}

function onDragEnd(): void {
  dragging.value = null
  drop.value = null
}

defineExpose({ add, run })
</script>

<template>
  <nav class="p-outline" aria-label="Sections">
    <header class="p-outline__head">
      <span>Contents</span>
      <PReportAddSection v-if="!report.locked" :report="report" @add="add" />
    </header>

    <ol ref="list" class="p-outline__list" @dragleave.self="drop = null">
      <li
        v-for="(section, index) in report.sections"
        :key="section.id"
        :data-section="section.id"
        :draggable="!report.locked"
        :class="{
          'is-finding': section.kind === 'finding',
          'is-dragging': dragging === section.id,
          'drop-before': drop?.index === index && !drop.after,
          'drop-after': drop?.index === index && drop.after,
        }"
        @dragstart="onDragStart($event, section.id)"
        @dragover="onDragOver($event, index)"
        @drop.prevent="onDrop"
        @dragend="onDragEnd"
      >
        <PReportOutlineRow
          :section="section"
          :number="numbers.get(section.id)"
          :active="selected === section.id"
          :issues="issues.get(section.id)"
          :locked="report.locked"
          :faded="view === 'executive' && !inExecutive(section.kind)"
          :confirming="confirming === section.id"
          :first="index === 0"
          :last="index === report.sections.length - 1"
          @select="emit('select', section.id)"
          @include="include(section.id, !section.included)"
          @move="(delta) => move(section.id, delta)"
          @step="(delta) => step(section.id, delta)"
          @confirm="(start) => ((confirming = start ? section.id : null), !start && focusRow(section.id))"
          @remove="remove(section.id)"
          @refresh="refresh(section.id)"
        />
      </li>
    </ol>

  </nav>
</template>

<style scoped src="./outline.css"></style>
