<script setup lang="ts">
/**
 * The head of the document: the report's title, written in place (Enter
 * or leaving the field saves, Escape reverts), and one line of who it is
 * for, who wrote it and when, which opens the details.
 */

import { computed, ref, watch } from 'vue'
import type { Report } from '@/api/reportTypes'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'
import { TEMPLATE_LABELS } from '@/utils/reports/kinds'

interface Props {
  report: Report
}

const props = defineProps<Props>()

const emit = defineEmits<{ details: [] }>()

const reports = useReportsStore()
const ui = useUiStore()

const title = ref<string>(props.report.title)

const facts = computed<string[]>(() => {
  const { client, program, tester, start_date: start, end_date: end } = props.report.meta

  return [client, program, tester, [start, end].filter(Boolean).join(' – ')].filter((item): item is string => Boolean(item))
})

watch(() => props.report.title, (next) => (title.value = next))

function save(): void {
  const next = title.value.replace(/\s+/g, ' ').trim()

  if (!next || next === props.report.title || props.report.locked) {
    title.value = props.report.title

    return
  }

  reports.update({ title: next }).catch((failure) => {
    title.value = props.report.title
    ui.fail(failure)
  })
}

function revert(event: KeyboardEvent): void {
  title.value = props.report.title
  ;(event.target as HTMLElement).blur()
}
</script>

<template>
  <header class="p-report-title">
    <textarea
      v-model="title"
      rows="1"
      maxlength="200"
      aria-label="Report title"
      :readonly="report.locked"
      @keydown.enter.prevent="($event.target as HTMLElement).blur()"
      @keydown.esc.prevent="revert"
      @blur="save"
    />

    <button type="button" @click="emit('details')">
      <template v-if="facts.length">{{ facts.join(' · ') }}</template>
      <template v-else>{{ TEMPLATE_LABELS[report.template] }} · {{ report.locked ? 'No details' : 'Add who it is for and who wrote it' }}</template>
    </button>
  </header>
</template>

<style scoped>
.p-report-title {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
}

.p-report-title textarea {
  width: 100%;
  padding: 0;
  border: 0;
  outline: none;
  resize: none;
  field-sizing: content;
  background: transparent;
  font-family: var(--font-display);
  font-size: var(--t-3xl);
  font-weight: 500;
  letter-spacing: -0.025em;
  line-height: 1.25;
  color: var(--fg);
}

.p-report-title button {
  font-size: var(--t-md);
  text-align: left;
  color: var(--fg-subtle);
}

.p-report-title button:hover {
  color: var(--fg);
}

.p-report-title button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 3px;
  border-radius: 2px;
}

@media (max-width: 639.98px) {
  .p-report-title textarea {
    font-size: var(--t-2xl);
  }
}
</style>
