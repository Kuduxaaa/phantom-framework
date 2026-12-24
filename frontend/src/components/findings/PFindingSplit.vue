<script setup lang="ts">
/**
 * Findings beside the one being read: a list to search and narrow by
 * severity on the left, the finding on the right. Where there is no room
 * for both, a finding takes the list's place until it is closed. Which
 * one is read is the findings store's inspected finding.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useElementSize } from '@vueuse/core'
import PFilterChip from '@/components/atoms/PFilterChip.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PFindingDetail from './PFindingDetail.vue'
import PFindingRowMenu from './PFindingRowMenu.vue'
import { useFindingInspector } from '@/composables/useFindingInspector'
import { useFindingsStore } from '@/stores/findings'
import type { Finding, Severity } from '@/types'
import { findingDetail, findingPlace, groupFindings, severityMix } from '@/utils/findingGroups'
import { isOpenFinding, searchFindings, statusLabel } from '@/utils/findingView'

interface Props {
  findings: Finding[]
}

const props = defineProps<Props>()

const ROOM = 820

const store = useFindingsStore()
const state = useFindingInspector()

const root = ref<HTMLElement | null>(null)
const { width } = useElementSize(root)

const query = ref<string>('')
const severity = ref<Severity | null>(null)

const wide = computed<boolean>(() => width.value >= ROOM)
const mix = computed(() => severityMix(props.findings))

const rows = computed(() => groupFindings(searchFindings(props.findings, query.value).filter((finding) => !severity.value || finding.severity === severity.value))
  .flatMap((group) => group.findings.map((finding) => ({ finding, name: group.name }))))

/**
 * The origin stands before the path once the findings are on several.
 */
const origins = computed<number>(() => new Set(props.findings.map((finding) => findingPlace(finding).origin)).size)

function address(finding: Finding): string {
  const { origin, path } = findingPlace(finding)

  return origins.value > 1 ? `${origin.replace(/^https?:\/\//, '')}${path}` : path
}

const read = computed<Finding | null>(() => (state.finding.value && props.findings.some((item) => item.id === state.finding.value!.id) ? state.finding.value : null))

/**
 * With room for both, something is always being read.
 */
watch([wide, () => rows.value[0]?.finding.id, () => read.value?.id], ([roomy, first, open]) => {
  if (roomy && first !== undefined && open === undefined) {
    store.inspect(first)
  }
}, { immediate: true })

onBeforeUnmount(() => store.inspect(null))
</script>

<template>
  <div ref="root" class="p-fsplit" :class="{ 'is-wide': wide }">
    <div v-if="findings.length > 3 && (wide || !read)" class="p-fsplit__tools">
      <PSearchInput v-model="query" class="p-fsplit__search" placeholder="Name, CWE or address" />
      <template v-if="mix.length > 1">
        <PFilterChip :active="!severity" @click="severity = null">All</PFilterChip>
        <PFilterChip v-for="part in mix" :key="part.severity" :active="severity === part.severity" @click="severity = severity === part.severity ? null : part.severity">{{ part.severity.toLowerCase() }} {{ part.count }}</PFilterChip>
      </template>
    </div>

    <div class="p-fsplit__panes">
      <div v-if="wide || !read" class="p-fsplit__list">
        <PFindingRowMenu v-for="{ finding, name } in rows" :key="finding.id" v-slot="{ onKey }" :finding="finding" :height="58" @open="store.inspect(finding.id)">
          <button type="button" class="p-fsplit__row" :class="{ 'is-on': finding.id === read?.id, 'is-settled': !isOpenFinding(finding) }" :aria-current="finding.id === read?.id || undefined" :title="finding.title" @click="store.inspect(finding.id)" @keydown="onKey">
            <PSeverityMark :level="finding.severity" />
            <span>
              <strong>{{ name }}</strong>
              <small><code>{{ address(finding) }}</code>{{ [findingDetail(finding), isOpenFinding(finding) ? '' : statusLabel(finding.status)].filter(Boolean).map((part) => ` · ${part}`).join('') }}</small>
            </span>
            <span class="sr-only">{{ finding.severity.toLowerCase() }}</span>
          </button>
        </PFindingRowMenu>
        <p v-if="!rows.length" class="p-fsplit__none">Nothing matches.</p>
      </div>

      <div v-if="read" class="p-fsplit__read">
        <PFindingDetail :finding="read" :state="state">
          <template #close>
            <PIconButton v-if="!wide" tooltip="Back to the list" tooltip-position="left" @click="state.close"><PIcon name="close" :size="14" /></PIconButton>
          </template>
        </PFindingDetail>
      </div>
    </div>
  </div>
</template>

<style scoped>
.p-fsplit__tools {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-bottom: 12px;
}

.p-fsplit__search {
  width: 240px;
  margin-right: 6px;
}

.p-fsplit__panes {
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.is-wide .p-fsplit__panes {
  display: grid;
  grid-template-columns: minmax(260px, 5fr) minmax(0, 7fr);
  height: clamp(480px, 78vh, 920px);
}

.is-wide .p-fsplit__list {
  overflow: auto;
  border-right: 1px solid var(--line);
}

.p-fsplit__read {
  display: flex;
  min-width: 0;
  min-height: 0;
}

.p-fsplit__row {
  position: relative;
  display: grid;
  grid-template-columns: 14px minmax(0, 1fr);
  align-items: start;
  gap: 12px;
  width: 100%;
  min-height: 58px;
  padding: 11px 16px;
  border-bottom: 1px solid var(--line-soft);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-fsplit__row > svg {
  margin-top: 4px;
}

.p-fsplit__row:hover {
  background: var(--hover);
}

.p-fsplit__row.is-on {
  background: var(--selected);
}

.p-fsplit__row.is-on::before {
  content: '';
  position: absolute;
  inset: 0 auto 0 0;
  width: 2px;
  background: var(--fg);
}

.p-fsplit__row:focus-visible {
  outline-offset: -2px;
}

.p-fsplit__row.is-settled {
  opacity: 0.6;
}

.p-fsplit__row > span {
  display: grid;
  gap: 2px;
  min-width: 0;
}

.p-fsplit__row :is(strong, small) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-fsplit__row strong {
  font-size: 14px;
  font-weight: 500;
}

.p-fsplit__row small {
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-fsplit__row code {
  font-family: var(--font-mono);
  font-size: 12px;
}

.p-fsplit__none {
  margin: 0;
  padding: 20px 16px;
  font-size: 13px;
  color: var(--fg-faint);
}
</style>
