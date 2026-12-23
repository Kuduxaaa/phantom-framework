<script setup lang="ts">
/**
 * What this scan observed against the previous finished scan of the
 * same target: issues new in it, still present, and no longer observed
 * (fixed, or out of the scan's reach this time). Each issue opens its
 * finding when there is one. Every row has the same action on right
 * click.
 */

import { ref, watch } from 'vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { scansApi } from '@/api/resources'
import type { ComparedIssue, ScanComparison } from '@/api/types'
import { useOpenObject } from '@/composables/useOpenObject'
import { useUiStore } from '@/stores/ui'
import type { Severity } from '@/types'
import { comparedMenu, type ComparedAction } from '@/utils/menus/scan'
import { onMenuKey } from '@/utils/menuKey'

interface Props {
  open:    boolean
  vaultId: number
  scanId:  number
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const ui = useUiStore()
const openObject = useOpenObject()

const result = ref<ScanComparison | null>(null)

const GROUPS: { key: 'new' | 'persisting' | 'gone'; label: string; hint: string }[] = [
  { key: 'new', label: 'New in this scan', hint: 'Not observed by the previous scan.' },
  { key: 'persisting', label: 'Still present', hint: 'Observed by both scans.' },
  { key: 'gone', label: 'No longer observed', hint: 'Fixed, or out of this scan’s reach; retest before closing.' },
]

watch(() => [props.open, props.scanId], async () => {
  result.value = null

  if (props.open) {
    result.value = await scansApi.compare(props.vaultId, props.scanId).catch((failure) => {
      ui.fail(failure)

      return null
    })
  }
}, { immediate: true })

function openIssue(issue: ComparedIssue): void {
  if (issue.finding_id !== null) {
    openObject('finding', issue.finding_id)
    emit('update:open', false)
  }
}

function run(action: ComparedAction, issue: ComparedIssue): void {
  if (action === 'open') openIssue(issue)
}
</script>

<template>
  <PComposer :open="open" title="Compare with the previous scan" :description="result?.other_id ? `Scan #${scanId} against scan #${result.other_id}` : `Scan #${scanId}`" @update:open="(value) => emit('update:open', value)">
    <p v-if="result && result.other_id === null" class="p-compare__note">No earlier finished scan of this target to compare with; everything this scan observed is new.</p>

    <template v-if="result">
      <section v-for="group in GROUPS" :key="group.key" class="p-compare__group">
        <h3>{{ group.label }} <span>{{ result[group.key].length }}</span></h3>
        <p class="p-compare__note">{{ group.hint }}</p>
        <ul>
          <li v-for="(issue, index) in result[group.key]" :key="`${group.key}${index}`">
            <ContextMenu :modal="false">
              <ContextMenuTrigger as-child>
                <button type="button" class="p-compare__row" :disabled="issue.finding_id === null" @click="openIssue(issue)" @keydown="onMenuKey">
                  <PSeverityBadge v-if="issue.severity" :level="issue.severity.toUpperCase() as Severity" />
                  <span class="p-compare__title">{{ issue.title }}</span>
                  <code>{{ issue.url }}</code>
                </button>
              </ContextMenuTrigger>
              <PObjectMenu :items="comparedMenu(issue.finding_id !== null)" :label="issue.title ?? 'Issue'" @pick="(action: ComparedAction) => run(action, issue)" />
            </ContextMenu>
          </li>
        </ul>
      </section>
    </template>
    <p v-else class="p-compare__note">Comparing…</p>
  </PComposer>
</template>

<style scoped>
.p-compare__group + .p-compare__group {
  margin-top: 20px;
}

.p-compare__group h3 {
  margin: 0;
  font-size: 13px;
  font-weight: 500;
}

.p-compare__group h3 span {
  margin-left: 6px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-compare__note {
  margin: 2px 0 8px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-compare__group ul {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-compare__row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 7px 8px;
  border: 0;
  border-radius: var(--r-2);
  background: transparent;
  font: inherit;
  font-size: 12.5px;
  text-align: left;
  color: var(--fg);
  cursor: pointer;
}

.p-compare__row:disabled {
  cursor: default;
}

.p-compare__row:hover:not(:disabled),
.p-compare__row:focus-visible,
.p-compare__row[data-state='open'] {
  background: var(--hover);
}

.p-compare__title {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-compare__row code {
  max-width: 45%;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-faint);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
