<script setup lang="ts">
/**
 * Repeater: raw HTTP requests in tabs kept by the backend, each sent on
 * demand with every send kept as a revision (`docs/guides/repeater.md`).
 *
 * The draft saves itself shortly after typing stops; Ctrl/⌘+Enter sends
 * from anywhere in the Repeater, Escape cancels a send in flight. Alt+T opens a tab, Alt+W closes the
 * active one and Alt+Shift+T reopens the last closed one (the browser
 * keeps Ctrl+T and Ctrl+W for itself). History, Intruder and the Decoder
 * open requests here through `open` and `openRaw`.
 */

import { useEventListener, useLocalStorage } from '@vueuse/core'
import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSplitDivider from '@/components/atoms/PSplitDivider.vue'
import PRepeaterBar from './PRepeaterBar.vue'
import PRepeaterRequestCard from './PRepeaterRequestCard.vue'
import PRepeaterResponseCard from './PRepeaterResponseCard.vue'
import PRepeaterSentCard from './PRepeaterSentCard.vue'
import type { FlowDetail } from '@/api/types'
import { useRepeaterDraft } from '@/composables/useRepeaterDraft'
import { useRepeaterHistory } from '@/composables/useRepeaterHistory'
import { useRepeaterSend } from '@/composables/useRepeaterSend'
import { useRepeaterTabs } from '@/composables/useRepeaterTabs'
import { useIntruderStore } from '@/stores/intruder'
import { useRepeaterStore } from '@/stores/repeater'
import { escapeTemplate } from '@/utils/intruder'
import { parseRepeaterRequest, targetHost, type Parsed } from '@/utils/repeater'
import { requestTarget } from '@/utils/repeaterTarget'

interface Props {
  visible: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ compared: [] }>()

const store = useRepeaterStore()
const tabs = useRepeaterTabs()
const draft = useRepeaterDraft()
const sender = useRepeaterSend()
const history = useRepeaterHistory()
const intruder = useIntruderStore()

const ratio = useLocalStorage<number>('phantom.repeater.ratio', 0.5)

const detail = computed(() => store.activeDetail)
const parsed = computed<Parsed>(() => (detail.value ? parseRepeaterRequest(detail.value.raw, detail.value.scheme, targetHost(detail.value)) : { input: null, error: null }))
const viewedChanges = computed(() => history.sends.value.find((item) => item.id === history.viewing.value?.send.id)?.changes)
const count = computed<number>(() => store.tabs.length)

function toIntruder(): void {
  const input = parsed.value.input

  if (!detail.value || !input) {
    return
  }

  const url = new URL(input.url)

  void intruder.fromTemplate({
    name:     `${input.method} ${url.host}${url.pathname}`,
    scheme:   url.protocol === 'http:' ? 'http' : 'https',
    host:     url.hostname,
    port:     Number(url.port) || (url.protocol === 'http:' ? 80 : 443),
    template: escapeTemplate(detail.value.raw),
  })
}

async function compare(other: 'previous' | 'latest'): Promise<void> {
  if (history.viewing.value && (await history.compare(history.viewing.value.send, other))) {
    emit('compared')
  }
}

/**
 * Open a captured flow in a new tab, optionally sending it at once.
 */
async function open(flow: FlowDetail, send = false): Promise<void> {
  const tab = await tabs.openFlow(flow)

  if (tab && send) {
    await sender.send(tab.id)
  }
}

/**
 * Open a raw request (from the Decoder) in a new tab.
 */
function openRaw(raw: string): void {
  void tabs.newTab(raw)
}

useEventListener(window, 'keydown', (event: KeyboardEvent) => {
  if (!props.visible) {
    return
  }

  if (event.key === 'Escape' && sender.activeSending.value) {
    event.preventDefault()
    void sender.cancel()

    return
  }

  if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
    event.preventDefault()
    void sender.send()

    return
  }

  if (!event.altKey || event.ctrlKey || event.metaKey) {
    return
  }

  const key = event.key.toLowerCase()

  if (key === 't' && event.shiftKey) {
    event.preventDefault()
    void tabs.reopen()
  } else if (key === 't') {
    event.preventDefault()
    void tabs.newTab()
  } else if (key === 'w' && store.activeId !== null) {
    event.preventDefault()
    void tabs.close(store.activeId)
  }
})

defineExpose({ open, openRaw, count })
</script>

<template>
  <div class="p-repeater">
    <PRepeaterBar :can-send="Boolean(parsed.input)" @intruder="toIntruder" />

    <div v-if="!store.active" class="p-repeater__empty">
      <div v-if="store.loading" class="p-repeater__skeleton" role="status" aria-busy="true" aria-label="Loading">
        <span v-for="line in 6" :key="line" class="phantom-skeleton" :style="{ width: `${80 - line * 8}%` }" aria-hidden="true" />
      </div>

      <PEmptyTorii v-else title="Nothing to repeat" hint="Right-click a request in History and choose Send to Repeater, or write one from scratch. Tabs are kept with your research.">
        <template #action>
          <PButton variant="secondary" @click="tabs.newTab()">
            <template #icon><PIcon name="plus" :size="12" /></template>
            New request
          </PButton>
        </template>
      </PEmptyTorii>
    </div>

    <div v-else-if="!detail" class="p-repeater__skeleton" role="status" aria-busy="true" aria-label="Loading">
      <span v-for="line in 6" :key="line" class="phantom-skeleton" :style="{ width: `${80 - line * 8}%` }" aria-hidden="true" />
    </div>

    <div v-else class="p-repeater__split" :style="{ '--split': `minmax(0, ${ratio}fr) 10px minmax(0, ${1 - ratio}fr)` }">
      <PRepeaterSentCard
        v-if="history.viewing.value"
        class="p-repeater__card"
        :send="history.viewing.value.send"
        :changes="viewedChanges"
        @restore="history.restore(history.viewing.value.send)"
        @back="history.close()"
      />

      <PRepeaterRequestCard
        v-else
        :key="detail.id"
        class="p-repeater__card"
        :tab="detail"
        :raw="detail.raw"
        :error="parsed.error"
        :note="detail.note"
        :state="draft.state.value"
        @update:raw="draft.edit"
        @send="sender.send()"
        @target="tabs.retarget(detail.id, $event)"
      />

      <PSplitDivider v-model="ratio" orientation="vertical" :min="0.25" :max="0.75" :reset="0.5" label="Resize request and response" />

      <PRepeaterResponseCard
        class="p-repeater__card"
        :result="store.results[detail.id]"
        :sending="sender.activeSending.value"
        :viewing="history.viewing.value"
        :target="requestTarget(detail).text"
        @compare="compare"
        @back="history.close()"
      />
    </div>
  </div>
</template>

<style scoped>
.p-repeater {
  container: repeater / inline-size;
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-repeater__split {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: var(--split);
  padding: 0 12px 12px;
}

@container repeater (width < 720px) {
  .p-repeater__split {
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: minmax(0, 1fr) minmax(0, 1fr);
    gap: 10px;
  }

  .p-repeater__split > :deep([role='separator']) {
    display: none;
  }
}

.p-repeater__card {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-repeater__empty {
  flex: 1;
  display: flex;
}

.p-repeater__empty > * {
  flex: 1;
}

.p-repeater__skeleton {
  display: grid;
  align-content: start;
  gap: 12px;
  padding: 24px;
}

.p-repeater__skeleton > * {
  height: 12px;
}
</style>
