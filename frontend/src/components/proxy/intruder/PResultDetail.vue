<script setup lang="ts">
/**
 * The selected result: what was sent and what came back, in the shared
 * message viewer with the payload values marked, secrets masked and the
 * selection menu (scope, Add to payloads) available. Below the table
 * (`below`) the request and the response sit side by side once the
 * detail is at least 900px wide, and stacked otherwise.
 */

import { computed } from 'vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import type { Attack, AttackResultDetail } from '@/api/intruderTypes'
import { requestHead, responseHead } from '@/utils/httpMessage'
import { payloadMarks, payloadSummary, resultAsFlow } from '@/utils/intruderResults'

interface Props {
  attack: Attack
  detail: AttackResultDetail | null
  index:  number | null
  below?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  below: false,
})

const flow = computed(() => (props.detail ? resultAsFlow(props.detail, props.attack) : null))
const marks = computed<string[]>(() => (props.detail ? payloadMarks(props.detail) : []))
</script>

<template>
  <aside class="p-result-detail" :class="{ 'is-below': below }">
    <template v-if="detail && flow">
      <header>
        <strong>#{{ detail.index }}</strong>
        <span class="p-result-detail__payloads">{{ payloadSummary(detail) }}</span>
        <span v-if="detail.error" class="p-result-detail__error">{{ detail.error }}</span>
        <span v-else-if="!detail.sent" class="p-result-detail__error">Not sent</span>
      </header>

      <div class="p-result-detail__messages">
        <PMessageView label="Request" :head="requestHead(flow)" :body="detail.request_body" :marks="marks" empty-text="No request" />
        <PMessageView label="Response" :head="detail.status_code ? responseHead(flow) : ''" :body="detail.response_body" :mime="detail.mime_type" :marks="marks" empty-text="No response" />
      </div>
    </template>

    <div v-else-if="index !== null" class="p-result-detail__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else class="p-result-detail__empty">Select a result to see its request and response.</p>
  </aside>
</template>

<style scoped>
.p-result-detail {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  box-shadow: inset 1px 0 0 var(--line-soft);
}

.p-result-detail header {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-result-detail header strong {
  font-family: var(--font-mono);
  font-size: var(--t-base);
}

.p-result-detail__payloads {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-result-detail__error {
  font-size: var(--t-sm);
  color: var(--err);
}

.p-result-detail__messages {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-rows: minmax(0, 1fr) minmax(0, 1.3fr);
}

.p-result-detail__messages > * + * {
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-result-detail.is-below {
  container-type: inline-size;
  box-shadow: inset 0 1px 0 var(--line-soft);
}

@container (min-width: 900px) {
  .is-below .p-result-detail__messages {
    grid-template-rows: minmax(0, 1fr);
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  }

  .is-below .p-result-detail__messages > * + * {
    box-shadow: inset 1px 0 0 var(--line-soft);
  }
}

.p-result-detail__loading {
  display: grid;
  gap: 10px;
  padding: 16px;
}

.p-result-detail__loading span {
  height: 120px;
  border-radius: var(--r-3);
}

.p-result-detail__empty {
  margin: auto;
  padding: 24px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
