<script setup lang="ts">
/**
 * The workspace's executive summary on its overview: the weighted risk of
 * open findings with the count per severity, what is overdue or under an
 * accepted risk, remediation progress, coverage, and, once
 * three weeks have any, the twelve-week trend of findings opened and resolved, with the Markdown summary to
 * download for a status update (`docs/guides/executive-summary.md`).
 */

import { computed, ref, watch } from 'vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import { API_BASE } from '@/api/http'
import { workspaceApi } from '@/api/resources'
import type { ExecutiveSummary } from '@/api/executiveTypes'
import { useWorkspaceStore } from '@/stores/workspace'
import { peakOf, SEVERITY_ORDER } from '@/utils/executive'

const workspace = useWorkspaceStore()

const summary = ref<ExecutiveSummary | null>(null)
const failed = ref<boolean>(false)

watch(() => workspace.ready, async () => {
  summary.value = null
  failed.value = false

  try {
    summary.value = await workspaceApi.executiveSummary()
  } catch {
    failed.value = true
  }
}, { immediate: true })

const peak = computed<number>(() => (summary.value ? peakOf(summary.value.trend) : 1))
const trending = computed<boolean>(() => (summary.value?.trend.filter((week) => week.opened || week.resolved).length ?? 0) >= 3)
const levels = computed(() => SEVERITY_ORDER.filter((key) => summary.value?.risk.open[key]))
const openTotal = computed<number>(() => (summary.value ? Object.values(summary.value.risk.open).reduce((sum, count) => sum + count, 0) : 0))
</script>

<template>
  <section class="p-exec" aria-label="Executive summary">
    <header class="p-block__head">
      <h2>Executive summary</h2>
      <a :href="`${API_BASE}/workspace/executive-summary/export`" download>Download</a>
    </header>

    <p v-if="failed" class="p-block__empty">The summary could not be computed.</p>
    <div v-else-if="!summary" class="phantom-skeleton p-exec__loading" aria-hidden="true" />

    <template v-else>
      <div class="p-group p-exec__risk">
        <div class="p-exec__score">
          <strong>{{ summary.risk.score }}</strong>
          <span>risk score, {{ openTotal }} open</span>
        </div>

        <div v-if="openTotal" class="p-exec__split" aria-hidden="true">
          <span v-for="severity in levels" :key="severity" :style="{ flexGrow: summary.risk.open[severity], background: `var(--sev-${severity})` }" />
        </div>

        <ul v-if="openTotal" class="p-exec__severities">
          <li v-for="severity in levels" :key="severity" :data-severity="severity">
            <PSeverityMark :level="severity" />
            <span>{{ summary.risk.open[severity] ?? 0 }}</span>{{ severity }}
          </li>
        </ul>
      </div>

      <dl class="p-group p-exec__facts">
        <div><dt>Overdue</dt><dd :data-alert="summary.risk.overdue > 0">{{ summary.risk.overdue }}</dd></div>
        <div><dt>Risk accepted</dt><dd>{{ summary.risk.accepted }}</dd></div>
        <div v-if="summary.remediation.percent !== null"><dt>Resolved</dt><dd>{{ summary.remediation.percent }}%</dd></div>
        <div v-if="summary.remediation.median_days !== null"><dt>Median time to fix</dt><dd>{{ summary.remediation.median_days }} d</dd></div>
        <div><dt>Targets tested in the last 30 days</dt><dd>{{ summary.coverage.tested_recent }} / {{ summary.coverage.targets }}</dd></div>
        <div><dt>Targets never tested</dt><dd :data-alert="summary.coverage.never_tested > 0">{{ summary.coverage.never_tested }}</dd></div>
      </dl>

      <figure v-if="trending" class="p-exec__trend" aria-label="Findings opened and resolved per week, last 12 weeks">
        <div class="p-exec__bars">
          <div v-for="week in summary.trend" :key="week.week" class="p-exec__week" :title="`Week of ${week.week}: ${week.opened} opened, ${week.resolved} resolved`">
            <span class="is-opened" :style="{ height: `${(week.opened / peak) * 100}%` }" />
            <span class="is-resolved" :style="{ height: `${(week.resolved / peak) * 100}%` }" />
          </div>
        </div>
        <figcaption><i class="is-opened" /> opened <i class="is-resolved" /> resolved, last 12 weeks</figcaption>
      </figure>
    </template>
  </section>
</template>

<style scoped>
.p-exec {
  display: flex;
  flex-direction: column;
}

.p-exec__loading {
  height: 160px;
  border-radius: var(--r-4);
}

.p-exec__risk {
  padding: 20px;
}

.p-exec__risk > * + * {
  border-top: 0;
}

.p-exec__score {
  display: flex;
  align-items: baseline;
  gap: 10px;
}

.p-exec__score strong {
  font-size: 40px;
  font-weight: 500;
  line-height: 1;
  letter-spacing: -0.03em;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-exec__score span {
  font-size: 14px;
  color: var(--fg-subtle);
}

.p-exec__split {
  display: flex;
  gap: 3px;
  height: 6px;
  margin-top: 20px;
}

.p-exec__split span {
  min-width: 6px;
  border-radius: 3px;
}

.p-exec__severities {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 20px;
  margin: 14px 0 0;
  padding: 0;
  list-style: none;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-exec__severities li {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-exec__severities li span {
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-exec__facts {
  margin: 16px 0 0;
}

.p-exec__facts > div {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  min-height: 46px;
  padding: 8px 20px;
  font-size: 14px;
}

.p-exec__facts dt {
  color: var(--fg-subtle);
}

.p-exec__facts dd {
  margin: 0;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--fg);
}

.p-exec__facts dd[data-alert='true'] {
  color: var(--danger-text, var(--fg));
}

.p-exec__trend {
  margin: 28px 0 0;
}

.p-exec__bars {
  display: grid;
  grid-template-columns: repeat(12, minmax(0, 1fr));
  align-items: end;
  gap: 4px;
  height: 56px;
}

.p-exec__week {
  display: flex;
  align-items: flex-end;
  gap: 1px;
  height: 100%;
}

.p-exec__week span {
  flex: 1;
  min-height: 1px;
  border-radius: 1px 1px 0 0;
}

.is-opened {
  background: var(--fg-faint);
}

.is-resolved {
  background: var(--success-text, var(--fg-muted));
}

.p-exec__trend figcaption {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 6px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-exec__trend figcaption i {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 2px;
}
</style>
