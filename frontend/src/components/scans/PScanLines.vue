<script setup lang="ts">
/**
 * Scans as plain rows: state, what ran, what it found and when. A row
 * opens the scan; right click opens its menu (`PScanRowMenu`).
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PScanRowMenu from './PScanRowMenu.vue'
import { shortAge } from '@/utils/shortAge'
import { LIVE } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'
import { SCAN_ICON, enginesText, outcomeText, scanOrigin } from '@/utils/scanView'

interface Props {
  scans:     ScanRecord[]
  inTarget?: boolean
}

defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()
</script>

<template>
  <ol class="p-lines">
    <li v-for="scan in scans" :key="scan.id">
      <PScanRowMenu v-slot="{ onKey }" :scan="scan" :in-target="inTarget" @open="emit('open', scan.id)">
        <button type="button" class="p-line" :title="scan.error_message ?? undefined" @click="emit('open', scan.id)" @keydown="onKey">
          <PRunningPulse v-if="LIVE.includes(scan.status)" :paused="scan.status === 'QUEUED'" />
          <PIcon v-else :name="SCAN_ICON[scan.status] ?? 'dot'" :size="14" />
          <span class="p-line__text">{{ inTarget ? enginesText(scan.engines) : scanOrigin(scan) }}</span>
          <span class="p-line__meta">{{ outcomeText(scan) }}</span>
          <span class="p-line__meta">{{ shortAge(scan.completed_at ?? scan.created_at) }}</span>
        </button>
      </PScanRowMenu>
    </li>
  </ol>
</template>
