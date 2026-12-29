<script setup lang="ts">
/**
 * The one HTTP message viewer and editor used across Phantom: proxy
 * history, repeater, findings evidence, comparer.
 *
 * Modes:
 *   Pretty  — the body formatted for its language (JSON, HTML/XML, form),
 *             foldable for JSON and markup.
 *   Raw     — the message as on the wire, highlighted. With `editable` it
 *             becomes the editor: a transparent textarea over the
 *             highlighted text, bound with `v-model`.
 *   Headers — the header lines as a table.
 *   Params  — query, form and top-level JSON parameters (requests).
 *   Parts   — the parts of a multipart body.
 *   Hex     — offset / hex / ASCII dump of the body bytes.
 *   Preview — images, and HTML rendered in a sandbox with scripts off.
 *
 * Code views have line numbers (a remembered preference), and Ctrl+F
 * inside the viewer opens find over the shown text. Long messages are
 * virtualized. A metadata row shows the content type, size, decoding
 * pipeline and flags. A captured body also offers the views enabled
 * plugins add for its media type (`PMessagePlugins`).
 *
 * Modes that make no sense for a message (Pretty for plain text, Preview
 * for JSON) are not offered. `marks` highlights every occurrence of the
 * given strings (a payload, a matched value). The chosen mode and line
 * wrapping are remembered as interface preferences. A narrow viewer
 * (`utils/viewer/fit`) wraps by default and remembers its own wrap
 * choice, so a body never runs out of a narrow pane while wide viewers
 * keep theirs.
 *
 * Secrets (credential headers, cookie values, sensitive parameters and
 * JSON fields, known token formats) are masked by default in every mode;
 * the toolbar reveals them in every viewer until they are hidden again. Copy copies what is
 * shown. An editor with hidden secrets is read-only until revealed, so a
 * placeholder can never be sent by mistake. The bound text and captured
 * bytes are never changed.
 *
 * The derived state lives in `useMessageContent`; this component only
 * picks which part renders it. Selected text gets the shared selection
 * menu (copy, scope actions for hosts and URLs, add to payloads with
 * the flow and part as its source; in an editable message, replace the
 * selection with a payload).
 *
 * An agent's highlight for this flow and part (`docs/agents/ui-control.md`)
 * switches to a code view if needed and marks the text or lines over what
 * is shown, so it never reveals a masked value; Esc or a click clears it.
 */

import { computed, nextTick, ref } from 'vue'
import { useElementSize, useLocalStorage } from '@vueuse/core'
import type { MessageBody } from '@/api/types'
import { useMarkRequest } from '@/composables/useAgentMark'
import { useMessageViewer } from '@/composables/useMessageViewer'
import { shownMatches } from '@/utils/uiControl/highlight'
import PSelectionMenu from '@/components/molecules/PSelectionMenu.vue'
import PAddToPayloads from '@/components/payloads/PAddToPayloads.vue'
import PInsertPayload from '@/components/payloads/PInsertPayload.vue'
import type { PayloadFlowPart } from '@/api/payloadTypes'
import PMessageCode from './PMessageCode.vue'
import PMessageEditor from './PMessageEditor.vue'
import PMessageFields from './PMessageFields.vue'
import PMessageFind from './PMessageFind.vue'
import PMessageLocked from './PMessageLocked.vue'
import PMessageMeta from './PMessageMeta.vue'
import PMessageParts from './PMessageParts.vue'
import PMessagePlugins from './PMessagePlugins.vue'
import PMessagePreview from './PMessagePreview.vue'
import PMessageToolbar from './PMessageToolbar.vue'
import { canMaskBody } from '@/utils/download'
import { isKey } from '@/utils/keys'
import { wrapPreference } from '@/utils/viewer/fit'

interface Props {
  head?:        string
  body?:        MessageBody | null
  mime?:        string | null
  editable?:    boolean
  label?:       string
  emptyText?:   string
  marks?:       string[]
  downloadUrl?: string | null
  flowId?:      number | null
  part?:        PayloadFlowPart | null
}

const props = withDefaults(defineProps<Props>(), {
  head:        '',
  body:        null,
  mime:        null,
  editable:    false,
  label:       '',
  emptyText:   'No message',
  marks:       () => [],
  downloadUrl: null,
  flowId:      null,
  part:        null,
})

const model = defineModel<string>({ default: '' })

const root = ref<HTMLElement | null>(null)
const editor = ref<InstanceType<typeof PMessageEditor> | null>(null)

const { width } = useElementSize(root)

const wrapPrefs = {
  wrap:       useLocalStorage<boolean>('phantom.viewer.wrap', true),
  wrapNarrow: useLocalStorage<boolean>('phantom.viewer.wrapNarrow', true),
}

const wrap = computed<boolean>({
  get: () => wrapPrefs[wrapPreference(width.value)].value,
  set: (value) => { wrapPrefs[wrapPreference(width.value)].value = value },
})

const view = useMessageViewer(props, model)

const { modes, mode, tokens, secrets, reveal, locked, previewHtml, isImage, imageSource, isEmpty, copy } = view

/**
 * Content type, size and decoding, for the toolbar's menu.
 */
const facts = computed<string>(() => {
  const meta = view.meta.value

  return meta && !isEmpty.value ? [meta.contentType, meta.size, meta.pipeline].filter(Boolean).join(' · ') : ''
})

useMarkRequest(
  () => (props.flowId && props.part && !props.editable ? `flow:${props.flowId}:${props.part}` : null),
  () => !isEmpty.value,
  async (mark) => {
    if (!view.codeMode.value) {
      mode.value = 'raw'
      await nextTick()
    }

    view.find.close()
    view.find.agent.value = shownMatches(view.code.lines.value, mark)

    return view.find.agent.value.length > 0
  },
)

/**
 * Ctrl+F (Cmd+F) inside the viewer opens find instead of the page's.
 */
function onKey(event: KeyboardEvent): void {
  if (event.key === 'Escape' && view.find.agent.value.length) {
    view.find.clearAgent()
  }

  if ((event.ctrlKey || event.metaKey) && isKey(event, 'f') && view.codeMode.value && !props.editable) {
    event.preventDefault()
    view.openFind()
  }
}
</script>

<template>
  <section ref="root" class="p-message" :class="{ 'is-wrapped': wrap }" tabindex="-1" @keydown="onKey" @pointerdown="view.find.clearAgent()">
    <PMessageToolbar
      v-model:mode="mode"
      v-model:reveal="reveal"
      v-model:wrap="wrap"
      v-model:numbers="view.numbers.value"
      :label="label"
      :facts="facts"
      :modes="modes"
      :secrets="secrets"
      :download-url="downloadUrl && body ? downloadUrl : null"
      :can-mask-download="canMaskBody(body)"
      :findable="view.codeMode.value && !editable"
      :foldable="view.code.folds.value.size > 0"
      :numbered="view.codeMode.value && !editable"
      @copy="copy"
      @find="view.openFind"
      @fold-all="view.code.foldAll"
      @unfold-all="view.code.unfoldAll"
    >
      <template v-if="$slots.lead" #lead><slot name="lead" /></template>
    </PMessageToolbar>

    <PMessageMeta v-if="view.meta.value && !isEmpty" :meta="view.meta.value" :dimensions="view.dimensions.value" />

    <PMessagePlugins v-if="flowId && part && !editable && !isEmpty" :flow-id="flowId" :part="part" :content-type="view.contentType.value" />

    <PMessageFind v-if="view.find.open.value && view.codeMode.value" :find="view.find" />

    <div v-if="isEmpty" class="p-message__empty">{{ emptyText }}</div>

    <PSelectionMenu v-else :source="flowId ? { kind: 'flow', id: flowId } : null">
      <PMessageLocked v-if="locked" :secrets="secrets" :code="view.code" :wrap="wrap" :numbers="view.numbers.value" @reveal="reveal = true" />

      <PMessageEditor v-else-if="editable" ref="editor" v-model="model" :tokens="tokens" :label="label" :wrap="wrap" />

      <PMessagePreview
        v-else-if="mode === 'preview'"
        :is-image="isImage"
        :image-source="imageSource"
        :html="previewHtml"
        @dimensions="(value) => (view.dimensions.value = value)"
      />

      <PMessageFields v-else-if="mode === 'headers' || mode === 'params'" :rows="view.fields.value" :label="mode === 'headers' ? 'Headers' : 'Parameters'" />

      <PMessageParts v-else-if="mode === 'multipart'" :parts="view.parts.value" />

      <div v-else-if="mode === 'hex' && secrets && !reveal" class="p-message__empty">
        The body contains hidden secrets. Reveal them to see the raw bytes.
      </div>

      <PMessageCode v-else :code="view.code" :find="view.find" :wrap="wrap" :numbers="view.numbers.value" />

      <template #actions="{ selection }">
        <PInsertPayload v-if="editable && !locked" @insert="(value: string) => editor?.replaceSelection(value)" />
        <PAddToPayloads :text="selection.text" :flow-id="flowId" :part="part" />
      </template>
    </PSelectionMenu>
  </section>
</template>

<style scoped>
.p-message {
  container: message / inline-size;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  height: 100%;
  overflow: hidden;
  outline: none;
}

.p-message__empty {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
