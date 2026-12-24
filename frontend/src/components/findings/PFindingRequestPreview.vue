<script setup lang="ts">
/**
 * One linked request shown in place under its row: the request or the
 * response in the shared message viewer (credentials masked until
 * revealed), copied as a cURL command (always masked) or opened in HTTP
 * history. Loaded when opened.
 */

import { onMounted, ref } from 'vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import { proxyApi } from '@/api/resources'
import type { FlowDetail } from '@/api/types'
import { useOpenObject } from '@/composables/useOpenObject'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { curlCommand, requestHead, responseHead } from '@/utils/httpMessage'
import { maskText } from '@/utils/secrets'

const props = defineProps<{ flowId: number }>()

const vaults = useVaultsStore()
const ui = useUiStore()
const openObject = useOpenObject()

const flow = ref<FlowDetail | null>(null)
const missing = ref<boolean>(false)
const part = ref<'request' | 'response'>('response')

onMounted(async () => {
  if (vaults.activeId === null) return

  try {
    flow.value = await proxyApi.flow(vaults.activeId, props.flowId)
  } catch {
    missing.value = true
  }
})

async function copyCurl(): Promise<void> {
  if (!flow.value) return

  const { command, binary } = curlCommand(flow.value)
  const text = maskText(command)
  const notes = [binary && 'binary body left out', text !== command && 'secrets redacted'].filter(Boolean)

  try {
    await navigator.clipboard.writeText(text)
    ui.notify(notes.length ? `Copied cURL command (${notes.join(', ')})` : 'Copied cURL command')
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <div class="p-request-preview">
    <p v-if="missing">This request is no longer in the history.</p>
    <p v-else-if="!flow">Loading…</p>
    <template v-else>
      <div class="p-request-preview__bar">
        <PSegmented v-model="part" label="Message" :options="[{ value: 'request', label: 'Request' }, { value: 'response', label: 'Response' }]" />
        <button type="button" @click="copyCurl">Copy as cURL</button>
        <button type="button" @click="openObject('flow', flow.id)">Open in Proxy</button>
      </div>
      <div class="p-request-preview__message">
        <PMessageView v-if="part === 'request'" label="Request" :head="requestHead(flow)" :body="flow.request_body" :flow-id="flow.id" part="request" />
        <PMessageView v-else label="Response" :head="responseHead(flow)" :body="flow.response_body" :mime="flow.mime_type" :flow-id="flow.id" part="response" empty-text="No response was recorded" />
      </div>
    </template>
  </div>
</template>

<style scoped>
.p-request-preview {
  margin: 4px 0 12px;
}

.p-request-preview p {
  margin: 0 0 0 30px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-request-preview__bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 16px;
  margin-bottom: 8px;
}

.p-request-preview__bar > button {
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-request-preview__bar > button:hover {
  color: var(--fg);
}

.p-request-preview__message {
  display: flex;
  flex-direction: column;
  height: 260px;
  overflow: hidden;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
}
</style>
