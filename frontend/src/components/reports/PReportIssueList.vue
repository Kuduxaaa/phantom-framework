<script setup lang="ts">
/**
 * Validation issues as a list: errors marked red, warnings amber, the
 * section they belong to named, and a click (or Enter) that leads to
 * where the issue is fixed when there is such a place.
 */

import type { ReportIssue } from '@/api/reportTypes'
import { issueTarget, type IssueTarget } from '@/utils/reports/validation'

interface Props {
  issues:    ReportIssue[]
  sections?: Map<number, string>
}

withDefaults(defineProps<Props>(), {
  sections: () => new Map(),
})

const emit = defineEmits<{ go: [target: IssueTarget] }>()

const ACTIONS: Record<string, string> = {
  details:  'Open details',
  comments: 'Open comments',
  add:      'Add section',
  section:  'Go to section',
}
</script>

<template>
  <ul class="p-issues">
    <li v-for="(issue, index) in issues" :key="`${issue.code}-${issue.section_id}-${index}`">
      <component
        :is="issueTarget(issue) ? 'button' : 'div'"
        :type="issueTarget(issue) ? 'button' : undefined"
        class="p-issues__item"
        :class="`is-${issue.level}`"
        :title="issueTarget(issue) ? ACTIONS[issueTarget(issue)!.type] : undefined"
        @click="issueTarget(issue) && emit('go', issueTarget(issue))"
      >
        <span class="p-issues__mark" :aria-label="issue.level" />
        <span class="p-issues__text">
          <span>{{ issue.message }}</span>
          <small v-if="issue.section_id !== null && sections.get(issue.section_id)">{{ sections.get(issue.section_id) }}</small>
        </span>
      </component>
    </li>
  </ul>
</template>

<style scoped>
.p-issues {
  display: flex;
  flex-direction: column;
  gap: 1px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-issues__item {
  width: 100%;
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 8px 10px;
  border-radius: var(--r-2);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

button.p-issues__item:hover {
  background: var(--hover);
}

button.p-issues__item:focus-visible {
  outline: none;
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-issues__mark {
  flex-shrink: 0;
  width: 7px;
  height: 7px;
  margin-top: 6px;
  border-radius: 2px;
  background: var(--warn);
}

.is-error .p-issues__mark {
  background: var(--err);
}

.p-issues__text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.is-error .p-issues__text {
  color: var(--fg);
}

.p-issues__text small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
