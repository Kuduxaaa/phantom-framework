<script setup lang="ts">
/**
 * The request and the response of an exchange as two separate cards.
 *
 * One card alone fills the space. Together they share it through a
 * draggable divider: stacked (`rows`, the request panel beside the
 * table) or side by side (`columns`, the detail below the table). Each
 * card keeps its own viewer toolbar. `ratio` is the request's share and
 * is remembered by the caller. The `lead` slot (the exchange's tabs) takes
 * the place of the label when one card is shown.
 */

import { computed } from 'vue'
import PSplitDivider from '@/components/atoms/PSplitDivider.vue'
import PRequestFailure from '@/components/proxy/PRequestFailure.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import { useWorkspaceStore } from '@/stores/workspace'
import { API_BASE } from '@/api/http'
import { requestHead, responseHead } from '@/utils/httpMessage'
import { MESSAGE_SPLIT } from '@/utils/detailLayout'
import type { FlowDetail } from '@/api/types'

interface Props {
  flow:         FlowDetail
  showRequest:  boolean
  showResponse: boolean
  direction:    'rows' | 'columns'
}

const props = defineProps<Props>()

const ratio = defineModel<number>('ratio', { required: true })

const workspace = useWorkspaceStore()

const together = computed<boolean>(() => props.showRequest && props.showResponse)

const limits = computed(() => (props.direction === 'columns' ? MESSAGE_SPLIT : { min: 0.2, max: 0.8, reset: 0.45 }))

const tracks = computed<Record<string, string> | undefined>(() => {
  if (!together.value) {
    return undefined
  }

  const template = `minmax(0, ${ratio.value}fr) 10px minmax(0, ${1 - ratio.value}fr)`

  return { [props.direction === 'columns' ? 'gridTemplateColumns' : 'gridTemplateRows']: template }
})

function bodyUrl(part: 'request' | 'response'): string | null {
  return !workspace.ready ? null : `${API_BASE}/flows/${props.flow.id}/body/${part}`
}
</script>

<template>
  <div class="p-detail__stack" :class="[`is-${direction}`, { 'is-split': together, 'is-flat': $slots.lead }]" :style="tracks">
    <section v-if="showRequest" class="p-detail__card">
      <PMessageView
        label="Request"
        :head="requestHead(flow)"
        :body="flow.request_body"
        :download-url="bodyUrl('request')"
        :flow-id="flow.id"
        part="request"
      >
        <template v-if="$slots.lead" #lead><slot name="lead" /></template>
      </PMessageView>
    </section>

    <PSplitDivider
      v-if="together"
      v-model="ratio"
      :orientation="direction === 'columns' ? 'vertical' : 'horizontal'"
      :min="limits.min"
      :max="limits.max"
      :reset="limits.reset"
      :step="0.05"
      label="Resize request and response"
    />

    <section v-if="showResponse" class="p-detail__card">
      <PRequestFailure v-if="flow.error" :error="flow.error" :host="flow.host" :answered="Boolean(flow.status_code)" />

      <PMessageView
        v-if="!flow.error || flow.status_code"
        label="Response"
        :flow-id="flow.id"
        part="response"
        :head="responseHead(flow)"
        :body="flow.response_body"
        :mime="flow.mime_type"
        :download-url="bodyUrl('response')"
        empty-text="No response was recorded"
      >
        <template v-if="$slots.lead" #lead><slot name="lead" /></template>
      </PMessageView>
    </section>
  </div>
</template>

<style scoped>
.p-detail__stack {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-rows: minmax(0, 1fr);
  padding: 0 10px 10px;
}

.p-detail__stack.is-columns {
  grid-template-columns: minmax(0, 1fr);
}

.p-detail__card {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-detail__stack.is-flat {
  padding: 0;
}

.is-flat .p-detail__card {
  border-radius: 0;
  background: transparent;
}

@media (max-width: 1366px) {
  .p-detail__stack:not(.is-flat) {
    padding: 0 8px 8px;
  }
}
</style>
