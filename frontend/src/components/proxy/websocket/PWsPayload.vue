<script setup lang="ts">
/**
 * The selected message's payload in the shared message viewer: text with
 * JSON pretty-printed, binary in the hex view, secrets masked until
 * revealed, and selections addable to payload collections. A message
 * the list showed clipped is fetched whole when it is opened.
 */

import { computed } from 'vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import type { WsFrame } from '@/api/websocketTypes'
import { closeLabel, directionLabel, opcodeLabel, payloadBody } from '@/utils/websocket'

interface Props {
  frame:  WsFrame | null
  flowId: number
}

const props = defineProps<Props>()

const label = computed<string>(() => {
  if (!props.frame) {
    return ''
  }

  const direction = directionLabel(props.frame.direction)

  return `${direction.arrow} #${props.frame.seq}`
})

const head = computed<string>(() => {
  const frame = props.frame

  return frame && opcodeLabel(frame.opcode) === 'close' ? `${closeLabel(frame.close_code)}${frame.close_reason ? `\n${frame.close_reason}` : ''}\n` : ''
})
</script>

<template>
  <section class="p-wspayload">
    <PMessageView
      v-if="frame"
      :label="label"
      :head="head"
      :body="frame.payload.bytes ? payloadBody(frame.payload, frame.truncated, frame.opcode) : null"
      :flow-id="flowId"
      :part="frame.direction === 'client' ? 'request_body' : 'response_body'"
      :empty-text="frame.truncated ? 'The payload was not stored (session byte limit)' : 'Empty payload'"
    />

    <p v-else class="p-wspayload__empty">Select a message to see its payload.</p>
  </section>
</template>

<style scoped>
.p-wspayload {
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-wspayload__empty {
  margin: auto;
  padding: 24px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
