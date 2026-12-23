<script setup lang="ts">
/**
 * Snapshots of the open report, newest first: frozen versions (taken on
 * demand, and whenever the report is finalised) with their number,
 * reason, label, checksum, size and time. Take one with an optional
 * label, read one (its HTML page with credentials masked, in a frame
 * that allows nothing), or export it under the redaction policy. A
 * snapshot never changes, so it exports the same forever. Below them,
 * the approval history: every move through review with who made it,
 * whether finalising was forced, and the reviewer's note.
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { fetchText } from '@/api/http'
import { reportsApi } from '@/api/resources'
import type { Report, ReportStatusEvent, ReportView, SnapshotSummary } from '@/api/reportTypes'
import { useReportExport } from '@/composables/useReportExport'
import { useReportReviewStore } from '@/stores/reportReview'
import { useUiStore } from '@/stores/ui'
import { formatBytes } from '@/utils/format'
import { snapshotExportUrl } from '@/utils/reports/exportUrl'

interface Props {
  open:   boolean
  report: Report
  view:   ReportView
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const review = useReportReviewStore()
const ui = useUiStore()
const exporter = useReportExport()

const label = ref<string>('')
const taking = ref<boolean>(false)
const reading = ref<SnapshotSummary | null>(null)
const page = ref<string>('')
const history = ref<ReportStatusEvent[]>([])

watch(() => props.open, (open) => {
  if (open) {
    reading.value = null
    void review.loadSnapshots()
    void reportsApi.history(props.report.vault_id, props.report.id).then((rows) => (history.value = rows)).catch(() => (history.value = []))
  }
})

async function take(): Promise<void> {
  taking.value = true

  try {
    const snapshot = await review.createSnapshot(label.value.trim() || null)

    label.value = ''
    ui.notify(`Snapshot ${snapshot?.number ?? ''} stored`)
  } catch (failure) {
    ui.fail(failure)
  } finally {
    taking.value = false
  }
}

async function read(item: SnapshotSummary): Promise<void> {
  try {
    const { text } = await fetchText(snapshotExportUrl(props.report.vault_id, props.report.id, item.id, { format: 'html', view: props.view, reveal: false }))

    page.value = text
    reading.value = item
  } catch (failure) {
    ui.fail(failure)
  }
}

function exportAs(kind: 'markdown' | 'html' | 'pdf' | 'docx', snapshot: SnapshotSummary): void {
  void exporter.run(kind, { report: props.report, view: props.view, snapshot })
}

function when(value: string | null): string {
  return value ? new Date(value).toLocaleString() : ''
}
</script>

<template>
  <PComposer :open="open" title="Snapshots" size="lg" :description="reading ? `Snapshot ${reading.number} · ${reading.label ?? (reading.reason === 'final' ? 'Finalised' : 'Manual')}` : 'Frozen versions of this report. Each keeps the rendered document and its SHA-256.'" @update:open="(value) => emit('update:open', value)">
    <template v-if="reading">
      <button type="button" class="p-snaps__back" @click="reading = null">← All snapshots</button>
      <p class="p-snaps__sum">{{ when(reading.created_at) }} · {{ formatBytes(reading.size) }} · <code :title="reading.checksum">{{ reading.checksum.slice(0, 16) }}</code></p>
      <iframe class="p-snaps__read" sandbox="" :srcdoc="page" :title="`Snapshot ${reading.number}`" referrerpolicy="no-referrer" />
    </template>

    <template v-else>
      <form class="p-snaps__new" @submit.prevent="take">
        <input v-model="label" type="text" maxlength="200" placeholder="Label (optional), e.g. Sent for triage" aria-label="Snapshot label" />
        <PButton type="submit" variant="secondary" size="md" :disabled="taking">{{ taking ? 'Storing…' : 'Take snapshot' }}</PButton>
      </form>

      <p v-if="review.snapshotsLoaded && !review.snapshots.length" class="p-snaps__empty">
        No snapshots yet. Take one before sending the report out; finalising takes one too.
      </p>

      <ul class="p-snaps__list">
        <li v-for="item in review.snapshots" :key="item.id" class="p-snaps__item">
          <span class="p-snaps__number">{{ item.number }}</span>

          <span class="p-snaps__main">
            <span class="p-snaps__title">
              {{ item.label ?? item.title }}
              <em :class="`is-${item.reason}`">{{ item.reason === 'final' ? 'Final' : 'Manual' }}</em>
            </span>
            <span class="p-snaps__meta">
              <time :datetime="item.created_at ?? undefined">{{ when(item.created_at) }}</time>
              · {{ formatBytes(item.size) }} · {{ item.finding_ids.length }} {{ item.finding_ids.length === 1 ? 'finding' : 'findings' }} ·
              <code :title="`SHA-256 ${item.checksum}`">{{ item.checksum.slice(0, 8) }}</code>
            </span>
          </span>

          <span class="p-snaps__tools">
            <button type="button" @click="read(item)">View</button>
            <DropdownMenu @update:open="(open) => open && exporter.ensurePolicy()">
              <DropdownMenuTrigger as-child>
                <button type="button" :disabled="exporter.busy.value">Export</button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" :side-offset="4" class="w-48">
                <DropdownMenuItem @select="exportAs('markdown', item)">Markdown (.md)</DropdownMenuItem>
                <DropdownMenuItem @select="exportAs('html', item)">HTML page (.html)</DropdownMenuItem>
                <DropdownMenuItem @select="exportAs('docx', item)">Word document (.docx)</DropdownMenuItem>
                <DropdownMenuItem @select="exportAs('pdf', item)">PDF (print dialog)</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </span>
        </li>
      </ul>

      <section v-if="history.length" class="p-snaps__history" aria-label="Approval history">
        <h3>Approval history</h3>
        <ol>
          <li v-for="event in [...history].reverse()" :key="event.id">
            <span>{{ event.from_status.replace('_', ' ') }} → <strong>{{ event.to_status.replace('_', ' ') }}</strong><em v-if="event.forced"> forced</em></span>
            <small>{{ event.actor }} · {{ when(event.created_at) }}</small>
            <p v-if="event.note">{{ event.note }}</p>
          </li>
        </ol>
      </section>
    </template>
  </PComposer>
</template>

<style scoped src="./snapshots.css"></style>
