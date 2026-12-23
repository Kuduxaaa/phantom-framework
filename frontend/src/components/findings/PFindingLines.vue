<script setup lang="ts">
/**
 * Findings as plain rows: severity dot, title, and quietly where it is
 * and how old. A row opens the finding; right click opens its menu
 * (`PFindingRowMenu`).
 */

import PFindingRowMenu from './PFindingRowMenu.vue'
import { shortAge } from '@/utils/shortAge'
import type { Finding } from '@/types'

interface Props {
  findings: Finding[]
  place?:   boolean
}

defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()
</script>

<template>
  <ol class="p-lines">
    <li v-for="finding in findings" :key="finding.id">
      <PFindingRowMenu v-slot="{ onKey }" :finding="finding" :height="40" @open="emit('open', finding.id)">
        <button type="button" class="p-line" @click="emit('open', finding.id)" @keydown="onKey">
          <span class="p-line__dot" :style="{ background: `var(--sev-${finding.severity.toLowerCase()})` }" />
          <span class="sr-only">{{ finding.severity.toLowerCase() }}: </span>
          <span class="p-line__text">{{ finding.title }}</span>
          <span v-if="place && finding.target_identifier" class="p-line__meta is-extra">{{ finding.target_identifier }}</span>
          <span class="p-line__meta">{{ shortAge(finding.created_at) }}</span>
        </button>
      </PFindingRowMenu>
    </li>
  </ol>
</template>
