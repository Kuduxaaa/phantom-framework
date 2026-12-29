<script setup lang="ts">
/**
 * Weaknesses as one line each: severity, name, CWE and in how many
 * places. A weakness in one place opens its finding; one in several
 * unfolds to its first places, and to the rest on request.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PUnfold from '@/components/molecules/PUnfold.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import { tn } from '@/i18n'
import type { Finding } from '@/types'
import { findingDetail, findingPlace, groupFindings, shownPlaces, type FindingGroup } from '@/utils/findingGroups'

interface Props {
  findings: Finding[]
  limit?:   number
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const groups = computed(() => groupFindings(props.findings).slice(0, props.limit))
const unfolded = ref<Set<string>>(new Set())
const whole = ref<Set<string>>(new Set())

function click(group: FindingGroup): void {
  if (group.findings.length === 1) {
    emit('open', group.findings[0]!.id)

    return
  }

  const next = new Set(unfolded.value)

  if (!next.delete(group.key)) {
    next.add(group.key)
  }

  unfolded.value = next
}
</script>

<template>
  <ol class="p-lines">
    <li v-for="group in groups" :key="group.key">
      <button type="button" class="p-line" :aria-expanded="group.findings.length > 1 ? unfolded.has(group.key) : undefined" @click="click(group)">
        <PSeverityMark :level="group.severity" />
        <span class="sr-only">{{ group.severity.toLowerCase() }}: </span>
        <span class="p-line__text">{{ group.name }}</span>
        <span v-if="group.cwe" class="p-line__meta is-extra">{{ group.cwe }}</span>
        <span class="p-line__meta">{{ group.findings.length === 1 ? findingPlace(group.findings[0]!).path : tn('findings.list.places', group.findings.length) }}</span>
        <PIcon v-if="group.findings.length > 1" name="chevron-right" :size="12" class="p-fgroups__fold" />
      </button>

      <PUnfold :open="unfolded.has(group.key)">
        <ol class="p-fgroups__places">
          <li v-for="finding in shownPlaces(group, whole.has(group.key))" :key="finding.id">
            <button type="button" class="p-line" @click="emit('open', finding.id)">
              <span class="p-line__text p-fgroups__path">{{ findingPlace(finding).path }}</span>
              <span class="p-line__meta is-extra">{{ findingDetail(finding) }}</span>
              <span class="p-line__meta">{{ findingPlace(finding).origin }}</span>
            </button>
          </li>
          <li v-if="shownPlaces(group, whole.has(group.key)).length < group.findings.length">
            <button type="button" class="p-line p-fgroups__more" @click="whole = new Set(whole).add(group.key)">
              {{ tn('findings.list.more', group.findings.length - shownPlaces(group, false).length) }}
            </button>
          </li>
        </ol>
      </PUnfold>
    </li>
  </ol>
</template>

<style scoped>
.p-fgroups__fold {
  flex-shrink: 0;
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

[aria-expanded='true'] > .p-fgroups__fold {
  transform: rotate(90deg);
}

.p-fgroups__places {
  margin: 0;
  padding: 0 0 6px 20px;
  list-style: none;
}

.p-fgroups__more {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-fgroups__path {
  font-family: var(--font-mono);
  font-size: var(--t-base);
}
</style>
