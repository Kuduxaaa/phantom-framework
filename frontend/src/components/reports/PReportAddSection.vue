<script setup lang="ts">
/**
 * "Add section" menu of the contents and the end of the document: every section kind with what it
 * holds, and a Finding submenu listing the findings that the
 * report does not include yet, most severe first.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent,
  DropdownMenuSubTrigger, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { Report, SectionKind } from '@/api/reportTypes'
import { useFindingsStore } from '@/stores/findings'
import { ADDABLE_KINDS, SECTION_KINDS } from '@/utils/reports/kinds'

interface Props {
  report: Report
  wide?:  boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ add: [kind: SectionKind, findingId?: number] }>()

const findings = useFindingsStore()

const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }

const available = computed(() => {
  const included = new Set(props.report.sections.map((section) => section.finding_id).filter((id) => id !== null))

  return findings.items.filter((finding) => !included.has(finding.id)).sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9))
})
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-add-section" :class="{ 'is-wide': wide }" aria-label="Add section" title="Add section">
        <PIcon name="plus" :size="14" />
        <span v-if="wide">Add a section</span>
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" :side-offset="6" class="w-72" @close-auto-focus.prevent>
      <DropdownMenuSub>
        <DropdownMenuSubTrigger class="p-add-section__item">
          <PIcon name="bug" :size="14" />
          <span><strong>Finding</strong><small>{{ available.length ? `${available.length} not in this report` : 'Every finding is included' }}</small></span>
        </DropdownMenuSubTrigger>
        <DropdownMenuSubContent class="w-80 max-h-80 overflow-y-auto">
          <DropdownMenuItem v-for="finding in available" :key="finding.id" class="p-add-section__finding" @select="emit('add', 'finding', finding.id)">
            <PSeverityBadge :level="finding.severity" variant="dot" />
            <span>{{ finding.title }}</span>
          </DropdownMenuItem>
          <p v-if="!available.length" class="p-add-section__none">No other findings here.</p>
        </DropdownMenuSubContent>
      </DropdownMenuSub>

      <DropdownMenuSeparator class="bg-hair" />

      <DropdownMenuItem v-for="kind in ADDABLE_KINDS" :key="kind" class="p-add-section__item" @select="emit('add', kind)">
        <PIcon :name="SECTION_KINDS[kind].icon" :size="14" />
        <span><strong>{{ SECTION_KINDS[kind].label }}</strong><small>{{ SECTION_KINDS[kind].hint }}</small></span>
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-add-section {
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-subtle);
}

.p-add-section:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-add-section__label {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-add-section__item span {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-add-section__item strong {
  font-size: var(--t-base);
  font-weight: 500;
}

.p-add-section__item small {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-add-section__finding span {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.p-add-section__none {
  margin: 0;
  padding: 8px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-add-section.is-wide {
  align-self: flex-start;
  width: auto;
  height: 32px;
  gap: 8px;
  margin-left: -10px;
  padding: 0 12px 0 10px;
  font-size: var(--t-md);
}
</style>
