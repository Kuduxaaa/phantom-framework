<script setup lang="ts">
/**
 * The findings to read, worst first: a search and the count of each
 * severity to narrow by once there are more than a few, then one row per
 * finding. A weakness found in several places is one heading with its
 * places under it, each marked only where it is less severe; in a long list only the first one starts open. The
 * arrow keys walk the rows, left and right fold a heading.
 */

import { computed, nextTick, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PFindingRowMenu from './PFindingRowMenu.vue'
import { t, tn } from '@/i18n'
import type { Finding, Severity } from '@/types'
import { findingDetail, findingPlace, groupFindings, severityMix, type FindingGroup } from '@/utils/findingGroups'
import { isOpenFinding, searchFindings } from '@/utils/findingView'
import { enumLabel } from '@/utils/menus/finding'

interface Props {
  findings: Finding[]
  read:     number | null
  follow:   boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [id: number]; first: [id: number | null] }>()

const FEW = 3
const LONG = 40

const root = ref<HTMLElement | null>(null)
const query = ref<string>('')
const severity = ref<Severity | null>(null)
const folds = ref<Map<string, boolean>>(new Map())
const focused = ref<string | null>(null)

const mix = computed(() => severityMix(props.findings))
const groups = computed(() => groupFindings(searchFindings(props.findings, query.value).filter((finding) => !severity.value || finding.severity === severity.value)))
const count = computed<number>(() => groups.value.reduce((sum, group) => sum + group.findings.length, 0))

const isOpen = (group: FindingGroup): boolean => folds.value.get(group.key) ?? (count.value <= LONG || group === groups.value[0])

const rowOf = (finding: Finding): string => `f${finding.id}`

const visible = computed<string[]>(() => groups.value.flatMap((group) => (group.findings.length === 1
  ? [rowOf(group.findings[0]!)]
  : [group.key, ...(isOpen(group) ? group.findings.map(rowOf) : [])])))

/**
 * The one row the Tab key stops at; the arrows reach the others.
 */
const stop = computed<string | undefined>(() => [focused.value, `f${props.read}`].find((key) => key !== null && visible.value.includes(key)) ?? visible.value[0])

/**
 * The origin stands before the path once the findings are on several.
 */
const origins = computed<number>(() => new Set(props.findings.map((finding) => findingPlace(finding).origin)).size)

function address(finding: Finding): string {
  const { origin, path } = findingPlace(finding)

  return origins.value > 1 ? `${origin.replace(/^https?:\/\//, '')}${path}` : path
}

function more(finding: Finding): string {
  return [findingDetail(finding), isOpenFinding(finding) ? '' : enumLabel(finding.status)].filter(Boolean).map((part) => ` · ${part}`).join('')
}

function fold(key: string, open: boolean): void {
  folds.value = new Map(folds.value).set(key, open)
}

function focus(key: string | undefined): void {
  if (key === undefined) {
    return
  }

  focused.value = key
  void nextTick(() => root.value?.querySelector<HTMLElement>(`[data-row="${CSS.escape(key)}"]`)?.focus())

  if (props.follow && /^f\d+$/.test(key)) {
    emit('open', Number(key.slice(1)))
  }
}

/**
 * Walk the rows from the keyboard; a key with nothing to do is left to
 * the page.
 */
function onKeys(event: KeyboardEvent): void {
  const key = (event.target as HTMLElement).closest<HTMLElement>('[data-row]')?.dataset.row

  if (key === undefined || event.altKey || event.ctrlKey || event.metaKey) {
    return
  }

  const at = visible.value.indexOf(key)
  const group = groups.value.find((item) => item.findings.length > 1 && (item.key === key || item.findings.some((finding) => rowOf(finding) === key)))

  const moves: Record<string, (() => void) | undefined> = {
    ArrowDown:  () => focus(visible.value[at + 1]),
    ArrowUp:    () => focus(visible.value[at - 1]),
    Home:       () => focus(visible.value[0]),
    End:        () => focus(visible.value.at(-1)),
    ArrowRight: group?.key === key ? () => (isOpen(group) ? focus(visible.value[at + 1]) : fold(key, true)) : undefined,
    ArrowLeft:  group ? () => (group.key === key ? fold(key, false) : focus(group.key)) : undefined,
  }

  const move = moves[event.key]

  if (move) {
    event.preventDefault()
    move()
  }
}

/**
 * Keep the finding being read in sight when it was chosen elsewhere.
 */
watch(() => props.read, async (id) => {
  const group = groups.value.find((item) => item.findings.length > 1 && item.findings.some((finding) => finding.id === id))

  if (group && !isOpen(group)) {
    fold(group.key, true)
  }

  if (id !== null) {
    await nextTick()
    root.value?.querySelector(`[data-row="f${id}"]`)?.scrollIntoView({ block: 'nearest' })
  }
}, { immediate: true })

watch(() => groups.value[0]?.findings[0]?.id ?? null, (id) => emit('first', id), { immediate: true })
</script>

<template>
  <div ref="root" class="p-findex">
    <div v-if="findings.length > FEW" class="p-findex__tools">
      <PSearchInput v-model="query" :placeholder="t('findings.list.search')" :aria-label="t('findings.list.search')" />
      <span v-if="mix.length > 1" class="p-findex__bar" aria-hidden="true">
        <i v-for="part in mix" :key="part.severity" :class="{ 'is-off': severity && severity !== part.severity }" :style="{ flexGrow: part.count, background: `var(--sev-${part.severity.toLowerCase()}-fill)` }" />
      </span>
      <div v-if="mix.length > 1" class="p-findex__mix">
        <button v-for="part in mix" :key="part.severity" type="button" :aria-pressed="severity === part.severity" :title="enumLabel(part.severity)" @click="severity = severity === part.severity ? null : part.severity">
          <PSeverityMark :level="part.severity" />{{ part.count }}<span class="sr-only">{{ enumLabel(part.severity) }}</span>
        </button>
      </div>
    </div>

    <ul class="p-findex__rows" :aria-label="t('findings.list.label')" @keydown="onKeys">
      <li v-for="group in groups" :key="group.key">
        <button v-if="group.findings.length > 1" type="button" class="p-findex__group" :data-row="group.key" :tabindex="stop === group.key ? 0 : -1" :aria-expanded="isOpen(group)" @focus="focused = group.key" @click="fold(group.key, !isOpen(group))">
          <PSeverityMark :level="group.severity" />
          <strong>{{ group.name }}</strong>
          <span :aria-label="tn('findings.list.places', group.findings.length)">{{ group.findings.length }}</span>
          <PIcon name="chevron-right" :size="12" />
        </button>

        <template v-if="group.findings.length === 1 || isOpen(group)">
          <PFindingRowMenu v-for="finding in group.findings" :key="finding.id" v-slot="{ onKey }" :finding="finding" :height="group.findings.length > 1 ? 34 : 58" @open="emit('open', finding.id)">
            <button
              type="button"
              class="p-findex__row"
              :class="{ 'is-on': finding.id === read, 'is-settled': !isOpenFinding(finding), 'is-place': group.findings.length > 1 }"
              :style="{ '--tone': `var(--sev-${finding.severity.toLowerCase()})` }"
              :data-row="rowOf(finding)"
              :tabindex="stop === rowOf(finding) ? 0 : -1"
              :aria-current="finding.id === read || undefined"
              :title="finding.title"
              @focus="focused = rowOf(finding)"
              @click="emit('open', finding.id)"
              @keydown="onKey"
            >
              <PSeverityMark v-if="group.findings.length === 1 || finding.severity !== group.severity" :level="finding.severity" />
              <span>
                <strong v-if="group.findings.length === 1">{{ group.name }}</strong>
                <small><code>{{ address(finding) }}</code>{{ more(finding) }}</small>
              </span>
              <span class="sr-only">{{ enumLabel(finding.severity) }}</span>
            </button>
          </PFindingRowMenu>
        </template>
      </li>
    </ul>
    <p v-if="!groups.length" class="p-findex__none">{{ t('findings.list.none') }}</p>
  </div>
</template>

<style scoped src="./finding-index.css"></style>
