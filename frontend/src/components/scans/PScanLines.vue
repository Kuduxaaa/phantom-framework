<script setup lang="ts">
/**
 * Scans as plain rows: state, what ran, what it found and when.
 * Failures of one address in a row are one entry, except in a target,
 * which lists every scan. A row
 * opens the scan; right click opens its menu (`PScanRowMenu`).
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PScanRowMenu from './PScanRowMenu.vue'
import { computed } from 'vue'
import { tn } from '@/i18n'
import { shortAge } from '@/utils/shortAge'
import { LIVE } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'
import { enginesText, foldFailures, outcomeText, scanIcon, scanOrigin } from '@/utils/scanView'

interface Props {
  scans:     ScanRecord[]
  inTarget?: boolean
  limit?:    number
}

const props = defineProps<Props>()

const runs = computed(() => (props.inTarget ? props.scans.map((scan) => ({ scan, times: 1 })) : foldFailures(props.scans)).slice(0, props.limit))

const emit = defineEmits<{ open: [id: number] }>()
</script>

<template>
  <ol class="p-lines">
    <li v-for="{ scan, times } in runs" :key="scan.id">
      <PScanRowMenu v-slot="{ onKey }" :scan="scan" :in-target="inTarget" @open="emit('open', scan.id)">
        <button type="button" class="p-line" :title="scan.error_message ?? undefined" @click="emit('open', scan.id)" @keydown="onKey">
          <PRunningPulse v-if="LIVE.includes(scan.status)" :paused="scan.status === 'QUEUED'" />
          <PIcon v-else :name="scanIcon(scan)" :size="14" />
          <span class="p-line__text" :class="{ 'p-wire': !inTarget }">{{ inTarget ? enginesText(scan.engines) : scanOrigin(scan) }}</span>
          <span class="p-line__meta is-outcome">{{ times > 1 ? tn('scans.failedInRow', times) : outcomeText(scan) }}</span>
          <span class="p-line__meta is-when">{{ shortAge(scan.completed_at ?? scan.created_at) }}</span>
        </button>
      </PScanRowMenu>
    </li>
  </ol>
</template>

<style scoped>
.p-line__text {
  flex: 1 0 auto;
  max-width: 75%;
}

.p-line__meta.is-outcome {
  flex-shrink: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
