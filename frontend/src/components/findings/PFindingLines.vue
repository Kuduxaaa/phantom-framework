<script setup lang="ts">
/**
 * Findings as plain rows: severity, title, and quietly where it is
 * and how old. A row opens the finding; right click opens its menu
 * (`PFindingRowMenu`).
 */

import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PFindingRowMenu from './PFindingRowMenu.vue'
import { shortAge } from '@/utils/shortAge'
import type { Finding } from '@/types'

interface Props {
  findings: Finding[]
  place?:   boolean
}

defineProps<Props>()

/**
 * The host a finding is on, with its port: a target can have several.
 */
function hostOf(finding: Finding): string {
  try {
    return new URL(finding.affected_url).host
  } catch {
    return finding.target_identifier ?? ''
  }
}

const emit = defineEmits<{ open: [id: number] }>()
</script>

<template>
  <ol class="p-lines">
    <li v-for="finding in findings" :key="finding.id">
      <PFindingRowMenu v-slot="{ onKey }" :finding="finding" :height="40" @open="emit('open', finding.id)">
        <button type="button" class="p-line" @click="emit('open', finding.id)" @keydown="onKey">
          <PSeverityMark :level="finding.severity" />
          <span class="sr-only">{{ finding.severity.toLowerCase() }}: </span>
          <span class="p-line__text">{{ finding.title }}</span>
          <span v-if="place && hostOf(finding)" class="p-line__meta is-extra">{{ hostOf(finding) }}</span>
          <span class="p-line__meta">{{ shortAge(finding.created_at) }}</span>
        </button>
      </PFindingRowMenu>
    </li>
  </ol>
</template>
