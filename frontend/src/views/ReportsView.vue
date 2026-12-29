<script setup lang="ts">
/**
 * Reports: the list of reports and the templates that start one, or the
 * open report as one document. The address carries which one is open
 * (`?report=`), so the browser's Back returns to the list. Edits are
 * saved before a report closes.
 */

import { onMounted, onUnmounted, ref, watch } from 'vue'
import { onBeforeRouteLeave, useRoute, useRouter } from 'vue-router'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PReportNew from '@/components/reports/PReportNew.vue'
import PReportStudio from '@/components/reports/PReportStudio.vue'
import PReportsHome from '@/components/reports/PReportsHome.vue'
import type { ReportTemplateName } from '@/api/reportTypes'
import { useFindingsStore } from '@/stores/findings'
import { useContextPart } from '@/composables/useWorkspaceContext'
import { titledItem } from '@/utils/agent/contextParts'
import { maskText } from '@/utils/secrets'
import { useReportsStore } from '@/stores/reports'
import { useWorkspaceStore } from '@/stores/workspace'

const route = useRoute()
const router = useRouter()
const reports = useReportsStore()
const findings = useFindingsStore()
const workspace = useWorkspaceStore()

const creating = ref<boolean>(false)
const startTemplate = ref<ReportTemplateName | null>(null)
const startFinding = ref<number | null>(null)
const studio = ref<InstanceType<typeof PReportStudio> | null>(null)

useContextPart('reports', () => (reports.active
  ? { page: 'reports/editor', open: [{ kind: 'report', id: reports.active.id }], state: { title: maskText(reports.active.title), status: reports.active.status, audience: reports.active.audience } }
  : { visible: { items: reports.reports.slice(0, 50).map((item) => titledItem('report', item.id, item.title, { status: item.status })), total: reports.reports.length } }))

/**
 * The report the address names, or null for the list.
 */
function requested(): number | null {
  const id = Number(route.query.report)

  return Number.isInteger(id) && id > 0 ? id : null
}

async function openFromRoute(): Promise<void> {
  const id = requested()

  if (!workspace.ready || route.name !== 'reports' || (reports.active?.id ?? null) === id) {
    return
  }

  await studio.value?.flush().catch(() => undefined)
  await reports.open(id)
}

function start(template: ReportTemplateName | null): void {
  startTemplate.value = template
  startFinding.value = null
  creating.value = true
}

/**
 * `?finding=` starts a report on that finding, then leaves the address.
 */
async function startFromRoute(): Promise<void> {
  const id = Number(route.query.finding)

  if (route.name !== 'reports' || !Number.isInteger(id) || id <= 0) {
    return
  }

  if (!findings.items.some((item) => item.id === id)) {
    await findings.load().catch(() => undefined)
  }

  const { finding: _finding, ...query } = route.query

  await router.replace({ query })

  startTemplate.value = 'bug_bounty'
  startFinding.value = id
  creating.value = true
}

function show(id: number | null): void {
  const { report: _report, section: _section, ...query } = route.query

  void router.push({ query: id === null ? query : { ...query, report: String(id) } })
}

onMounted(() => {
  void reports.load()
  void reports.loadTemplates()

  if (!findings.items.length) {
    void findings.load().catch(() => undefined)
  }

  void openFromRoute()
  void startFromRoute()
})

watch(() => route.query.finding, () => void startFromRoute())

watch([() => route.query.report, () => workspace.ready], () => void openFromRoute())

watch(() => reports.active?.id ?? null, (id) => {
  if (id !== requested() && !reports.opening) {
    show(id)
  }
})

onBeforeRouteLeave(async () => {
  await studio.value?.flush().catch(() => undefined)
})

onUnmounted(() => void reports.open(null))
</script>

<template>
  <PMainPanel>
    <PReportStudio v-if="reports.active" ref="studio" :key="reports.active.id" :report="reports.active" @close="show(null)" />

    <div v-else-if="reports.opening" class="p-reports-wait" aria-busy="true">Opening report…</div>

    <PReportsHome v-else @start="start" @open="show" />
  </PMainPanel>

  <PReportNew v-model:open="creating" :template="startTemplate" :finding="startFinding" />
</template>

<style scoped>
.p-reports-wait {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
