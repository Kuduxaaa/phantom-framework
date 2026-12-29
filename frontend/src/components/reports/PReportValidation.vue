<script setup lang="ts">
/**
 * Validation of the open report: a verdict, then errors (they block
 * export and finalising) and warnings, each naming its section and
 * leading to where it is fixed. Checked again shortly after every
 * change; "Check again" runs it now.
 */

import { computed } from 'vue'
import type { Report } from '@/api/reportTypes'
import { useReportReviewStore } from '@/stores/reportReview'
import type { IssueTarget } from '@/utils/reports/validation'
import PReportIssueList from './PReportIssueList.vue'

interface Props {
  report: Report
}

const props = defineProps<Props>()

const emit = defineEmits<{ go: [target: IssueTarget] }>()

const review = useReportReviewStore()

const titles = computed(() => new Map(props.report.sections.map((section) => [section.id, section.title])))
const result = computed(() => review.validation)

const verdict = computed<string>(() => {
  if (!result.value) return review.validating ? 'Checking the report…' : 'Not checked yet.'
  if (result.value.errors.length) return 'Blocking problems: export and finalising need them fixed, or an explicit override.'
  if (result.value.warnings.length) return 'Ready to export. The warnings are worth a look.'
  return 'Ready to export and finalise.'
})
</script>

<template>
  <div class="p-validation">
    <div class="p-validation__verdict" :class="result ? (result.errors.length ? 'is-error' : result.warnings.length ? 'is-warning' : 'is-ok') : ''">
      <span class="p-validation__mark" />
      <p>{{ verdict }}</p>
    </div>

    <button type="button" class="p-validation__again" :disabled="review.validating" @click="review.validate()">
      {{ review.validating ? 'Checking…' : 'Check again' }}
    </button>

    <template v-if="result">
      <section v-if="result.errors.length">
        <h3>Errors <span>{{ result.errors.length }}</span></h3>
        <PReportIssueList :issues="result.errors" :sections="titles" @go="(target) => emit('go', target)" />
      </section>

      <section v-if="result.warnings.length">
        <h3>Warnings <span>{{ result.warnings.length }}</span></h3>
        <PReportIssueList :issues="result.warnings" :sections="titles" @go="(target) => emit('go', target)" />
      </section>
    </template>
  </div>
</template>

<style scoped>
.p-validation {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.p-validation__verdict {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-soft);
}

.p-validation__verdict p {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-validation__mark {
  flex-shrink: 0;
  width: 8px;
  height: 8px;
  margin-top: 5px;
  border-radius: 2px;
  background: var(--fg-faint);
}

.is-error .p-validation__mark {
  background: var(--err);
}

.is-warning .p-validation__mark {
  background: var(--warn);
}

.is-ok .p-validation__mark {
  background: var(--ok);
}

.p-validation__again {
  align-self: flex-start;
  margin-top: -6px;
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-validation__again:hover:not(:disabled) {
  color: var(--fg);
}

.p-validation h3 {
  display: flex;
  gap: 6px;
  margin: 0 0 4px;
  padding: 0 10px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-validation h3 span {
  letter-spacing: 0;
  font-variant-numeric: tabular-nums;
}
</style>
