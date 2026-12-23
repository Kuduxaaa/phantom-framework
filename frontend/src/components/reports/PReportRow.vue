<script setup lang="ts">
/**
 * One report in the list: title (search words highlighted), what kind it
 * is, how many findings and open comments, its status once it left the
 * draft, and the last change (the exact time on hover). Click or Enter
 * opens it. Right click (or Shift+F10) opens its menu
 * (`utils/menus/report.ts`); F2 renames in place and Delete asks to
 * delete it in the row.
 */

import { computed, nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import PHighlightText from '@/components/notes/PHighlightText.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { ReportSummary } from '@/api/reportTypes'
import type { ReportExportKind } from '@/composables/useReportExport'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useReportRowActions } from '@/composables/useReportRowActions'
import { reportMenu, type ReportAction } from '@/utils/menus/report'
import { onMenuKey } from '@/utils/menuKey'
import { STATUS_LABELS, TEMPLATE_LABELS } from '@/utils/reports/kinds'
import { shortAge } from '@/utils/shortAge'

interface Props {
  report: ReportSummary
  active: boolean
  query:  string
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: []; export: [kind: ReportExportKind] }>()

const menu = useObjectMenu()
const actions = useReportRowActions()

const renaming = ref<boolean>(false)
const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)
const draft = ref<string>('')
const field = ref<HTMLInputElement | null>(null)
const row = ref<HTMLButtonElement | null>(null)

const changed = computed<string>(() => props.report.updated_at ?? props.report.created_at ?? '')
const about = computed<string>(() => [
  TEMPLATE_LABELS[props.report.template],
  props.report.finding_count === 1 ? '1 finding' : `${props.report.finding_count} findings`,
  props.report.open_comments ? `${props.report.open_comments} open ${props.report.open_comments === 1 ? 'comment' : 'comments'}` : '',
].filter(Boolean).join(' · '))
const items = computed(() => reportMenu(props.report))

function refocus(): void {
  void nextTick(() => row.value?.focus())
}

async function startRename(): Promise<void> {
  if (props.report.locked) {
    return
  }

  draft.value = props.report.title
  renaming.value = true
  await nextTick()
  field.value?.select()
}

function finishRename(save: boolean): void {
  if (!renaming.value) {
    return
  }

  renaming.value = false

  if (save) {
    void actions.rename(props.report, draft.value)
  }

  refocus()
}

async function remove(): Promise<void> {
  busy.value = true

  if (!(await actions.remove(props.report))) {
    confirming.value = false
    refocus()
  }

  busy.value = false
}

function keep(): void {
  confirming.value = false
  refocus()
}

function run(action: ReportAction): void {
  const report = props.report

  if (action.startsWith('export:')) {
    emit('export', action.slice(7) as ReportExportKind)

    return
  }

  switch (action) {
    case 'open':   emit('open'); break
    case 'rename': void startRename(); break
    case 'submit': void actions.move(report, 'in_review'); break
    case 'draft':
    case 'reopen': void actions.move(report, 'draft'); break
    case 'attach': menu.attach('report', report.id, report.title); break
    case 'delete': confirming.value = true; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'F2') {
    event.preventDefault()
    void startRename()
  } else if (event.key === 'Delete') {
    event.preventDefault()
    confirming.value = true
  } else {
    onMenuKey(event)
  }
}
</script>

<template>
  <PRowConfirm v-if="confirming" :message="`Delete ${report.title} with its sections and snapshots?`" :busy="busy" :height="60" @keep="keep" @confirm="remove" />

  <input
    v-else-if="renaming"
    ref="field"
    v-model="draft"
    class="p-report-row__rename"
    maxlength="200"
    aria-label="Report title"
    @keydown.enter.prevent="finishRename(true)"
    @keydown.esc.stop.prevent="finishRename(false)"
    @blur="finishRename(true)"
  />

  <ContextMenu v-else :modal="false">
    <ContextMenuTrigger as-child>
      <button
        ref="row"
        type="button"
        class="p-report-row"
        :class="{ 'is-active': active }"
        :aria-current="active ? 'true' : undefined"
        @click="emit('open')"
        @keydown="onKey"
      >
        <span class="p-report-row__title"><PHighlightText :text="report.title" :query="query" /></span>
        <span class="p-report-row__meta">{{ about }}</span>
        <span v-if="report.status !== 'draft'" class="p-report-row__status" :class="`is-${report.status}`">
          <PIcon v-if="report.locked" name="lock" :size="12" />{{ STATUS_LABELS[report.status] }}
        </span>
        <time v-if="changed" :datetime="changed" :title="new Date(changed).toLocaleString()">{{ shortAge(new Date(changed)) }}</time>
      </button>
    </ContextMenuTrigger>

    <PObjectMenu :items="items" :label="report.title" @pick="run" />
  </ContextMenu>
</template>

<style scoped src="./report-row.css"></style>
