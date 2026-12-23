<script setup lang="ts">
/**
 * The Reports page: every report, the last changed first, and under
 * them the templates a new one starts from. With no report yet the
 * templates are the page. Search shows once the list is long enough to
 * need it. Exports from a row's menu run here (technical view), so a
 * refusal because of blocking errors can offer "Export anyway".
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import type { ReportSummary, ReportTemplate, ReportTemplateName } from '@/api/reportTypes'
import { useReportExport, type ReportExportKind } from '@/composables/useReportExport'
import { useReportsStore } from '@/stores/reports'
import { metaLabel } from '@/utils/reports/details'
import { recentReports } from '@/utils/reports/grouping'
import PReportConfirm from './PReportConfirm.vue'
import PReportRow from './PReportRow.vue'

const SEARCH_FROM = 8

const emit = defineEmits<{ start: [template: ReportTemplateName | null]; open: [id: number] }>()

const reports = useReportsStore()
const exporter = useReportExport()

const search = ref<string>('')

const shown = computed(() => recentReports(reports.reports, search.value))
const empty = computed<boolean>(() => reports.loaded && !reports.reports.length && !reports.error)

const refused = computed<boolean>({
  get: () => exporter.refusal.value !== null,
  set: (open) => !open && (exporter.refusal.value = null),
})

function needs(template: ReportTemplate): string {
  return template.required_meta.length ? `Needs ${template.required_meta.map(metaLabel).join(', ')}` : ''
}

function exportReport(report: ReportSummary, kind: ReportExportKind): void {
  void exporter.run(kind, { report, view: 'technical' })
}

async function anyway(): Promise<void> {
  const retry = exporter.refusal.value?.retry

  exporter.refusal.value = null
  await retry?.()
}
</script>

<template>
  <div class="p-reports-home">
    <header class="p-reports-home__head">
      <h1>Reports</h1>
      <PButton v-if="!empty" variant="primary" size="md" @click="emit('start', null)">New report</PButton>
    </header>

    <p v-if="empty" class="p-reports-home__lead">Turn your findings into a document you can send. Pick what you are writing; the findings fill in most of it.</p>

    <p v-if="reports.error && !reports.reports.length" class="p-reports-home__note" role="alert">
      {{ reports.error }} <button type="button" @click="reports.load()">Retry</button>
    </p>

    <section v-if="reports.reports.length" aria-label="Your reports">
      <PSearchInput v-if="reports.reports.length >= SEARCH_FROM" v-model="search" class="p-reports-home__search" placeholder="Search reports" />

      <ul class="p-reports-home__list">
        <li v-for="item in shown" :key="item.id">
          <PReportRow :report="item" :active="false" :query="search" @open="emit('open', item.id)" @export="(kind) => exportReport(item, kind)" />
        </li>
      </ul>

      <p v-if="!shown.length" class="p-reports-home__note">
        No report matches “{{ search }}”. <button type="button" @click="search = ''">Clear search</button>
      </p>
    </section>

    <section v-if="reports.templates.length" aria-labelledby="p-reports-templates">
      <h2 v-if="!empty" id="p-reports-templates">Start another</h2>

      <div class="p-reports-home__templates">
        <button v-for="template in reports.templates" :key="template.name" type="button" :title="needs(template) || undefined" @click="emit('start', template.name)">
          <strong>{{ template.name === 'custom' ? 'Blank report' : template.title }}</strong>
          <span>{{ template.description }}</span>
          <PIcon name="arrow-right" :size="14" />
        </button>
      </div>
    </section>

    <PReportConfirm
      v-model:open="refused"
      title="Export refused"
      description="The report has blocking problems. Open it to fix them, or export it as it is."
      :issues="exporter.refusal.value?.errors ?? []"
    >
      <template #actions>
        <PButton variant="ghost" size="md" @click="anyway">Export anyway</PButton>
        <PButton variant="primary" size="md" @click="refused = false">Close</PButton>
      </template>
    </PReportConfirm>
  </div>
</template>

<style scoped src="./reports-home.css"></style>
