<script setup lang="ts">
/**
 * One past send opened from the history: a banner with its outcome and
 * actions (compare its response with the previous or the latest send,
 * back to the latest response), and its response. Its request is shown
 * beside it, in place of the draft (`PRepeaterSentCard`).
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import PRequestFailure from '@/components/proxy/PRequestFailure.vue'
import type { OpenSend } from '@/composables/useRepeaterHistory'
import { formatBytes } from '@/utils/format'
import { responseHead } from '@/utils/httpMessage'
import { fmtRel } from '@/utils/time'
import { sendOutcome } from '@/utils/repeater'

interface Props {
  open: OpenSend
}

defineProps<Props>()

const emit = defineEmits<{
  compare: [other: 'previous' | 'latest']
  back:    []
}>()

</script>

<template>
  <div class="p-sendview">
    <header class="p-sendview__banner">
      <div class="p-sendview__what">
        <strong>Send #{{ open.send.id }} · {{ sendOutcome(open.send) }}</strong>
        <span>{{ fmtRel(new Date(open.send.sent_at)) }}<template v-if="open.flow"> · {{ open.flow.duration_ms ?? 0 }} ms · {{ formatBytes(open.flow.response_size) }}</template><template v-if="open.send.note"> · {{ open.send.note }}</template></span>
      </div>

      <button type="button" class="p-sendview__action" @click="emit('compare', 'previous')">vs previous</button>
      <button type="button" class="p-sendview__action" @click="emit('compare', 'latest')">vs latest</button>
      <button type="button" class="p-sendview__close" aria-label="Back to the latest response" @click="emit('back')">
        <PIcon name="close" :size="12" />
      </button>
    </header>

    <PRequestFailure v-if="open.flow?.error" :error="open.flow.error" :host="open.flow.host" :answered="Boolean(open.flow.status_code)" />

    <PMessageView
      v-if="open.flow && (!open.flow.error || open.flow.status_code)"
      :flow-id="open.flow.id"
      part="response"
      label="Response"
      :head="responseHead(open.flow)"
      :body="open.flow.response_body"
      :mime="open.flow.mime_type"
    />

    <div v-else-if="!open.flow" class="p-sendview__gone">
      {{ open.send.status === 'cancelled' ? 'This send was cancelled; nothing came back.' : 'The response is no longer in history (deleted or pruned). The request sent is kept.' }}
    </div>
  </div>
</template>

<style scoped>
.p-sendview {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-sendview__banner {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 10px 8px 14px;
  border-bottom: 1px solid var(--line-soft);
}

.p-sendview__what {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-sendview__what strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
  font-weight: 500;
}

.p-sendview__what span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sendview__action {
  height: 26px;
  padding: 0 9px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  white-space: nowrap;
}

.p-sendview__action:hover {
  color: var(--fg);
}

.p-sendview__close {
  width: 26px;
  height: 26px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-sendview__close:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-sendview__gone {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  font-size: var(--t-base);
  text-align: center;
  color: var(--fg-faint);
}
</style>
