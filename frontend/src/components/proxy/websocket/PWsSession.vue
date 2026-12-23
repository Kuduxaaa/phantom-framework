<script setup lang="ts">
/**
 * The Messages view of a WebSocket session: its summary, the filterable
 * message list and, below a draggable divider, the selected message's
 * payload. The split ratio is remembered as an interface preference.
 */

import { useLocalStorage } from '@vueuse/core'
import { computed } from 'vue'
import PSplitDivider from '@/components/atoms/PSplitDivider.vue'
import PWsFrameList from './PWsFrameList.vue'
import PWsPayload from './PWsPayload.vue'
import PWsSummary from './PWsSummary.vue'
import PWsToolbar from './PWsToolbar.vue'
import type { WsSessionSummary } from '@/api/websocketTypes'
import { useWsFrames } from '@/composables/useWsFrames'

interface Props {
  flowId:  number
  summary: WsSessionSummary | null
}

const props = defineProps<Props>()

const ratio = useLocalStorage<number>('phantom.ws.ratio', 0.55)

const state = useWsFrames(computed(() => props.flowId), computed(() => props.summary))
</script>

<template>
  <div class="p-wssession" :style="{ gridTemplateRows: `minmax(0, ${ratio}fr) 10px minmax(0, ${1 - ratio}fr)` }">
    <section class="p-wssession__card">
      <PWsSummary v-if="state.summary.value" :summary="state.summary.value" />
      <PWsToolbar :state="state" :flow-id="flowId" />
      <PWsFrameList :state="state" />
    </section>

    <PSplitDivider
      v-model="ratio"
      orientation="horizontal"
      :min="0.25"
      :max="0.8"
      :reset="0.55"
      :step="0.05"
      label="Resize messages and payload"
    />

    <PWsPayload :frame="state.selected.value" :flow-id="flowId" />
  </div>
</template>

<style scoped>
.p-wssession {
  flex: 1;
  min-height: 0;
  display: grid;
  padding: 0 10px 10px;
}

.p-wssession__card {
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}
</style>
