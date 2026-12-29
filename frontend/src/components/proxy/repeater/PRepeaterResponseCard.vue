<script setup lang="ts">
/**
 * Response card of the Repeater: a past send opened from the history, a
 * refused send's message (out of scope, malformed), the failure of the
 * last send (TLS, network, timeout), the last response, a skeleton while
 * sending, or a hint before the first send. A response from another
 * address than the tab sends to now names where it came from.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import PRequestFailure from '@/components/proxy/PRequestFailure.vue'
import PRepeaterSendView from './PRepeaterSendView.vue'
import type { OpenSend } from '@/composables/useRepeaterHistory'
import type { TabResult } from '@/stores/repeater'
import { formatBytes } from '@/utils/format'
import { responseHead } from '@/utils/httpMessage'
import { otherSource } from '@/utils/repeater'

interface Props {
  result:  TabResult | undefined
  sending: boolean
  viewing: OpenSend | null
  target:  string
}

const props = defineProps<Props>()

const emit = defineEmits<{
  compare: [other: 'previous' | 'latest']
  back:    []
}>()

const source = computed<string | null>(() => (props.result?.flow ? otherSource(props.result.send?.url ?? props.result.flow.url, props.target) : null))
</script>

<template>
  <section>
    <PRepeaterSendView
      v-if="viewing"
      :open="viewing"
      @compare="emit('compare', $event)"
      @back="emit('back')"
    />

    <div v-else-if="sending" class="p-repeater__loading" role="status" aria-busy="true" aria-label="Loading">
      <div v-for="line in 8" :key="line" class="phantom-skeleton" :style="{ width: `${90 - line * 7}%` }" aria-hidden="true" />
    </div>

    <div v-else-if="result?.error" class="p-repeater__state is-err">
      <PIcon name="close" :size="14" />
      {{ result.error }}
    </div>

    <div v-else-if="result?.send?.status === 'cancelled'" class="p-repeater__state">Cancelled. Nothing was recorded.</div>

    <PRequestFailure v-else-if="result?.flow?.error && !result.flow.status_code" :error="result.flow.error" :host="result.flow.host" />

    <template v-else-if="result?.flow">
      <PRequestFailure v-if="result.flow.error" :error="result.flow.error" :host="result.flow.host" answered />

      <p v-if="source" class="p-repeater__source">This answer came from {{ source }}. Send to get one from the new address.</p>

      <PMessageView
        :flow-id="result.flow.id"
        part="response"
        :label="`${result.flow.duration_ms ?? 0} ms · ${formatBytes(result.flow.response_size)}`"
        :head="responseHead(result.flow)"
        :body="result.flow.response_body"
        :mime="result.flow.mime_type"
      />
    </template>

    <div v-else-if="result?.send" class="p-repeater__state">The response of the last send is no longer in history.</div>

    <div v-else class="p-repeater__state">Send the request to see the response.</div>
  </section>
</template>

<style scoped>
.p-repeater__state {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 24px;
  font-size: var(--t-base);
  color: var(--fg-faint);
  text-align: center;
}

.p-repeater__state.is-err {
  color: var(--err);
}

.p-repeater__source {
  margin: 0;
  padding: 10px 16px;
  border-bottom: 1px solid var(--line-soft);
  font-size: var(--t-base);
  color: var(--warn);
}

.p-repeater__loading {
  display: grid;
  gap: 10px;
  padding: 18px 16px;
}

.p-repeater__loading > * {
  height: 12px;
}
</style>
