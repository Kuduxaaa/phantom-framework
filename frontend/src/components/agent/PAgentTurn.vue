<script setup lang="ts">
/**
 * One written message (the turn header is drawn once by the thread):
 * the user's words as a soft surface with a subtle delivery note
 * (queued, failed with Retry), an agent's reply as Markdown through the
 * notes' safe renderer as plain reading prose (`agent-prose.css`:
 * highlighted code with Copy in its own scrolling box, reference chips
 * that open their module; a bold-only line becomes a section heading,
 * `replyBlocks.ts`), streaming with a thin vermillion caret that never
 * shifts the layout, and errors with what went wrong and, on the last
 * one, Try again. A complete reply
 * gets its evidence line (`PAgentEvidence`): the references it cites,
 * checked against the vault, also label the chips in its text.
 */

import { computed, ref } from 'vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import type { NoteLink } from '@/api/notesTypes'
import type { BridgeRef, Message } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { formatClock } from '@/i18n/format'
import { deliveryLabel, messageShape } from '@/utils/agent/activity'
import { readableMarks, replyBlocks } from '@/utils/agent/replyBlocks'
import { parseMarkdown } from '@/utils/notes/markdown'
import { maskText } from '@/utils/secrets'
import PAgentEvidence from './PAgentEvidence.vue'
import PAgentRefChip from './PAgentRefChip.vue'
import './agent-prose.css'
import './agent-turn.css'

interface Props {
  message: Message
  text:    string
  gap?:    boolean
  online:  boolean
  busy?:   boolean
  last?:   boolean
}

const props = withDefaults(defineProps<Props>(), {
  gap:  false,
  busy: false,
  last: false,
})

const emit = defineEmits<{ retry: []; again: [] }>()

const links = ref(new Map<string, NoteLink>())

function checked(found: NoteLink[]): void {
  links.value = new Map(found.map((link) => [`${link.kind}:${link.id}`, link]))
}

const failure = computed<string[]>(() => maskText(props.message.content).split('\n\n').filter(Boolean))
const shape = computed(() => messageShape(props.message))
const blocks = computed(() => replyBlocks(parseMarkdown(readableMarks(props.text))))
const refs = computed<BridgeRef[]>(() => props.message.refs ?? [])
const note = computed<string | null>(() => deliveryLabel(props.message.delivery, props.online, props.message.failed_reason, props.busy))

const time = computed<string>(() => {
  const at = props.message.created_at ? new Date(props.message.created_at) : null

  return at ? formatClock(at) : ''
})
</script>

<template>
  <article v-if="shape === 'user'" class="p-turn p-turn--user" :class="{ 'is-failed': message.delivery === 'failed' }" :aria-label="t('agent.turn.you', { time })">
    <div class="p-turn__body">{{ maskText(message.content) }}</div>

    <div v-if="refs.length" class="p-turn__refs">
      <PAgentRefChip v-for="item in refs" :key="`${item.kind}:${item.id}`" :item="item" />
    </div>

    <p v-if="note" class="p-turn__meta" :class="{ 'is-failed': message.delivery === 'failed' }">
      <span>{{ note }}</span>
      <button v-if="message.delivery === 'failed'" type="button" class="p-turn__link" @click="emit('retry')">{{ t('agent.turn.retry') }}</button>
    </p>

    <time v-else-if="time" class="p-turn__time" :datetime="message.created_at ?? undefined">{{ time }}</time>
  </article>

  <article v-else-if="shape === 'error'" class="p-turn p-turn--error" role="alert">
    <div class="p-turn__body">{{ failure[0] ?? t('agent.turn.agentError') }}</div>
    <div v-if="failure.length > 1" class="p-turn__cause">{{ failure.slice(1).join('\n') }}</div>
    <button v-if="last" type="button" class="p-turn__again" @click="emit('again')">{{ t('agent.turn.again') }}</button>
  </article>

  <p v-else-if="shape === 'system'" class="p-turn p-turn--system">{{ maskText(message.content) }}</p>

  <article v-else class="p-turn p-turn--agent" :aria-busy="message.streaming">
    <div class="p-turn__md" :class="{ 'is-streaming': message.streaming }">
      <PNoteMarkdown v-if="text.trim()" :blocks="blocks" :reveal="false" :links="links" readonly />
      <span v-else-if="message.streaming" class="p-turn__caret" :aria-label="t('agent.turn.writing')" />
    </div>

    <p v-if="gap" class="p-turn__gap">{{ t('agent.turn.gap') }}</p>

    <PAgentEvidence v-if="!message.streaming && message.type === 'text' && text.trim()" :vault-id="message.vault_id" :message-id="message.id" :text="text" @links="checked" />

    <div v-if="refs.length" class="p-turn__refs">
      <PAgentRefChip v-for="item in refs" :key="`${item.kind}:${item.id}`" :item="item" />
    </div>
  </article>
</template>
