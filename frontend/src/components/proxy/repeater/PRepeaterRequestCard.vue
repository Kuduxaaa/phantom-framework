<script setup lang="ts">
/**
 * Request card of the Repeater: the raw HTTP editor, or the Fields view
 * (method, path, query parameters and headers as rows, written back into
 * the raw text), and a footer with the view switch, the HTTP version it is
 * sent with (written on its first line), the address it is sent to, what is wrong with it if anything (a slip in the first line
 * with a button that corrects it), the tab's note about a
 * partially loaded body, and whether the draft is saved on the backend. Ctrl/⌘+Enter anywhere in the card
 * emits `send`.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import PRepeaterFields from './PRepeaterFields.vue'
import PRepeaterTarget from './PRepeaterTarget.vue'
import type { TabRead } from '@/api/repeaterTypes'
import type { DraftState } from '@/composables/useRepeaterDraft'
import { requestLineIssue, type LineIssue } from '@/utils/repeater'
import { requestVersion, withVersion, type HttpVersion } from '@/utils/requestVersion'
import type { TargetInput } from '@/utils/repeaterTarget'

interface Props {
  tab:   TabRead
  raw:   string
  error: string | null
  note:  string | null
  state: DraftState
}

const props = defineProps<Props>()

const emit = defineEmits<{
  'update:raw': [value: string]
  send:         []
  target:       [value: TargetInput]
}>()

const STATE_LABEL: Record<DraftState, string> = {
  idle:   '',
  saving: 'Saving…',
  saved:  'Saved',
  error:  'Not saved',
}

const VIEWS: { value: 'raw' | 'fields'; label: string }[] = [
  { value: 'raw', label: 'Raw' },
  { value: 'fields', label: 'Fields' },
]

const view = ref<'raw' | 'fields'>('raw')
const issue = computed<LineIssue | null>(() => requestLineIssue(props.raw))

const version = computed<string | null>(() => requestVersion(props.raw))
const other = computed<HttpVersion>(() => (version.value === 'HTTP/2' ? 'HTTP/1.1' : 'HTTP/2'))

const model = computed<string>({
  get: () => props.raw,
  set: (value) => emit('update:raw', value),
})
</script>

<template>
  <section @keydown.ctrl.enter.prevent="emit('send')" @keydown.meta.enter.prevent="emit('send')">
    <PMessageView v-if="view === 'raw'" v-model="model" editable label="Request" />
    <PRepeaterFields v-else v-model="model" />

    <footer class="p-repeater__foot">
      <PSegmented v-model="view" :options="VIEWS" label="Request view" />
      <PRepeaterTarget :tab="tab" @change="emit('target', $event)" />
      <button v-if="version" type="button" class="p-repeater__version" :title="`Sent as ${version}. Click for ${other}`" :aria-label="`Sent as ${version}, switch to ${other}`" @click="model = withVersion(raw, other)">{{ version }}</button>
      <span class="p-repeater__hint" :class="{ 'is-err': error, 'is-warn': !error && issue }" :title="error ?? issue?.text ?? note ?? undefined">{{ error ?? issue?.text ?? note }}</span>
      <PButton v-if="issue" variant="ghost" size="sm" @click="model = issue.fixed">{{ issue.label }}</PButton>
      <span class="p-repeater__save" :class="`is-${state}`">{{ STATE_LABEL[state] }}</span>
    </footer>
  </section>
</template>

<style scoped>
.p-repeater__foot {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 14px;
  border-top: 1px solid var(--line-soft);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-repeater__foot > :deep(.p-segmented) {
  flex-shrink: 0;
  flex-wrap: nowrap;
}

.p-repeater__version {
  flex-shrink: 0;
  height: 26px;
  margin-left: -8px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  cursor: pointer;
  transition: background var(--dur) var(--ease), color var(--dur) var(--ease);
}

.p-repeater__version:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-repeater__hint {
  flex: 0 1 auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-repeater__foot .is-err {
  color: var(--err);
}

.p-repeater__foot .is-warn {
  color: var(--warn);
}

.p-repeater__save {
  flex-shrink: 0;
  margin-left: auto;
  font-size: var(--t-sm);
  transition: color var(--dur) var(--ease);
}

.p-repeater__save.is-saved {
  color: var(--ok);
}

.p-repeater__save.is-error {
  color: var(--err);
}
</style>
