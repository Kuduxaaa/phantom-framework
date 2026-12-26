<script setup lang="ts">
/**
 * What a scan observed against an earlier finished scan of the same
 * target, the one before it unless another is chosen: issues new in it,
 * no longer observed (fixed, or out of the scan's reach this time) and
 * still present. An issue with a finding opens it; right click has the
 * same action.
 */

import { computed, ref, watch } from 'vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { scansApi } from '@/api/resources'
import type { ComparedIssue, ScanComparison } from '@/api/types'
import { useScansStore } from '@/stores/scans'
import { useWorkspaceStore } from '@/stores/workspace'
import type { ScanRecord, Severity } from '@/types'
import { comparedMenu, type ComparedAction } from '@/utils/menus/scan'
import { onMenuKey } from '@/utils/menuKey'
import { maskUrl } from '@/utils/secrets'
import { fmtRel } from '@/utils/time'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [findingId: number] }>()

const scans = useScansStore()
const workspace = useWorkspaceStore()

const other = ref<string>('')
const result = ref<ScanComparison | null>(null)
const failed = ref<string>('')

const GROUPS: { key: 'new' | 'persisting' | 'gone'; label: string; hint: string }[] = [
  { key: 'new', label: 'New', hint: 'The earlier scan did not observe these.' },
  { key: 'gone', label: 'No longer observed', hint: 'Fixed, or out of this scan’s reach. Retest before closing.' },
  { key: 'persisting', label: 'Still present', hint: 'Both scans observed these.' },
]

const options = computed(() => scans.items
  .filter((item) => item.target_id === props.scan.target_id && item.id < props.scan.id && item.status === 'COMPLETED')
  .sort((a, b) => b.id - a.id)
  .map((item) => ({ value: String(item.id), label: `Scan #${item.id}, ${fmtRel(item.completed_at ?? item.created_at)}` })))

const groups = computed(() => (result.value ? GROUPS.map((group) => ({ ...group, issues: result.value![group.key] })).filter((group) => group.issues.length) : []))

let request = 0

async function load(): Promise<void> {
  if (!workspace.ready) return

  const mine = ++request

  failed.value = ''

  try {
    const next = await scansApi.compare(props.scan.id, other.value ? Number(other.value) : undefined)

    if (mine === request) {
      result.value = next
      other.value = next.other_id === null ? '' : String(next.other_id)
    }
  } catch (failure) {
    if (mine === request) {
      failed.value = failure instanceof Error ? failure.message : 'Could not compare the scans'
    }
  }
}

function choose(value: string): void {
  other.value = value
  void load()
}

watch(() => [props.scan.id, props.scan.status], () => {
  other.value = ''
  result.value = null
  void load()
}, { immediate: true })

function openIssue(issue: ComparedIssue): void {
  if (issue.finding_id !== null) {
    emit('open', issue.finding_id)
  }
}

function run(action: ComparedAction, issue: ComparedIssue): void {
  if (action === 'open') openIssue(issue)
}
</script>

<template>
  <div class="p-changes">
    <p v-if="failed" class="p-block__empty">{{ failed }}. <button type="button" class="p-changes__retry" @click="load">Try again</button></p>
    <p v-else-if="!result" class="p-block__empty" role="status">Comparing…</p>
    <p v-else-if="result.other_id === null" class="p-block__empty">This is the first finished scan of {{ scan.target_identifier }}. Scan it again later to see what was fixed and what is new.</p>

    <template v-else>
      <div class="p-changes__against">
        <span>Compared with</span>
        <PSelect :model-value="other" :options="options" size="sm" label="Earlier scan" @update:model-value="choose" />
      </div>

      <p v-if="result.partial" class="p-block__empty">Coverage limits restrict this comparison to observed findings.</p>
      <p v-else-if="!groups.length" class="p-block__empty">The comparison found no changes in observed findings.</p>

      <section v-for="group in groups" :key="group.key" class="p-block">
        <header class="p-block__head"><h2>{{ group.label }} <span>{{ group.issues.length }}</span></h2></header>
        <p class="p-block__empty">{{ group.hint }}</p>
        <ul class="p-lines">
          <li v-for="(issue, index) in group.issues" :key="`${group.key}${index}`">
            <ContextMenu :modal="false">
              <ContextMenuTrigger as-child>
                <button type="button" class="p-line" :disabled="issue.finding_id === null" @click="openIssue(issue)" @keydown="onMenuKey">
                  <PSeverityMark v-if="issue.severity" :level="issue.severity as Lowercase<Severity>" />
                  <span class="p-line__text">{{ issue.title }}</span>
                  <span v-if="issue.url" class="p-line__meta p-changes__url">{{ maskUrl(issue.url) }}</span>
                </button>
              </ContextMenuTrigger>
              <PObjectMenu :items="comparedMenu(issue.finding_id !== null)" :label="issue.title ?? 'Issue'" @pick="(action: ComparedAction) => run(action, issue)" />
            </ContextMenu>
          </li>
        </ul>
      </section>
    </template>
  </div>
</template>

<style scoped>
.p-changes {
  display: flex;
  flex-direction: column;
  gap: 28px;
}

.p-changes__against {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-changes__retry {
  text-decoration: underline;
}

.p-changes__url {
  max-width: 45%;
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@container (max-width: 560px) {
  .p-changes__url {
    display: none;
  }
}
</style>
