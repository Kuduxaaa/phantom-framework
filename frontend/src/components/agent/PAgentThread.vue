<script setup lang="ts">
/**
 * The open conversation as turns (`utils/agent/turns.ts`): the user's
 * messages as soft surfaces, each agent turn plain on the sheet with
 * its reasoning, grouped tool steps, tasks, approvals and text in a
 * tight rhythm, Copy and Quote under a completed reply (`replies.ts`),
 * a wider gap between turns, and a Working turn at the end while the
 * agent is busy (`utils/agent/working.ts`). It follows the
 * newest text while the reader is at the bottom (streams, cards that
 * grow, expanded rows included) and leaves the scroll alone when they
 * scrolled up. An approval that still waits is shown over the composer
 * (`PAgentWorkspace`) and joins the thread once decided. A polite live region announces completed replies.
 */

import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentMessagesStore } from '@/stores/agentMessages'
import { useAgentWorkStore } from '@/stores/agentWork'
import type { Message } from '@/api/bridgeTypes'
import type { TimelineRow } from '@/utils/agent/timeline'
import { messageShape } from '@/utils/agent/activity'
import { latestAgentTurn, turnReply, type Reply } from '@/utils/agent/replies'
import { displayText } from '@/utils/agent/stream'
import { threadTurns } from '@/utils/agent/turns'
import { isPlainReply, visibleRows, workingState } from '@/utils/agent/working'
import { maskText } from '@/utils/secrets'
import PAgentApproval from './PAgentApproval.vue'
import PAgentPendingTurn from './PAgentPendingTurn.vue'
import PAgentReasoning from './PAgentReasoning.vue'
import PAgentReplyActions from './PAgentReplyActions.vue'
import PAgentTask from './PAgentTask.vue'
import PAgentTools from './PAgentTools.vue'
import PAgentTurn from './PAgentTurn.vue'
import PAgentWorking from './PAgentWorking.vue'
import './agent-thread.css'

interface Props {
  rows:      TimelineRow[]
  agentName: string
  online:    boolean
  loading:   boolean
  compact?:  boolean
  external?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  compact:  false,
  external: false,
})

const conversations = useAgentConversationsStore()
const messages = useAgentMessagesStore()
const work = useAgentWorkStore()

const scroller = ref<HTMLElement | null>(null)
const column = ref<HTMLElement | null>(null)
const pinned = ref<boolean>(true)

const working = computed(() => workingState(props.rows, props.online))
const turns = computed(() => threadTurns(visibleRows(props.rows)))
const replying = computed<number | null>(() => props.rows.flatMap((row) => (row.kind === 'task' && row.task.state === 'running' && isPlainReply(row.task) ? [row.task.id] : []))[0] ?? null)
const latest = computed<string | null>(() => latestAgentTurn(turns.value))
const lastMessage = computed<number | null>(() => props.rows.flatMap((row) => (row.kind === 'message' ? [row.message.id] : [])).at(-1) ?? null)
const replies = computed(() => new Map<string, Reply | null>(turns.value.map((turn) => [turn.key, turn.speaker === 'agent' ? turnReply(turn.items, (message) => maskText(text(message))) : null])))
const streamed = computed<number>(() => props.rows.reduce((sum, row) => sum + (row.kind === 'message' ? messages.streams[row.message.id]?.text.length ?? 0 : 0), 0))

function text(message: Message): string {
  return displayText(message.content, message.streaming, messages.streams[message.id])
}

function onScroll(): void {
  const element = scroller.value

  if (element) {
    pinned.value = element.scrollHeight - element.scrollTop - element.clientHeight < 48
  }
}

async function follow(force = false): Promise<void> {
  await nextTick()

  if (scroller.value && (pinned.value || force)) {
    scroller.value.scrollTop = scroller.value.scrollHeight
  }
}

watch(() => [props.rows.length, streamed.value, Boolean(working.value)], () => void follow())
watch(() => conversations.activeId, () => {
  pinned.value = true
  void follow(true)
}, { immediate: true })

let observer: ResizeObserver | null = null

onMounted(() => {
  observer = new ResizeObserver(() => void follow())

  if (column.value) {
    observer.observe(column.value)
  }
})

onBeforeUnmount(() => observer?.disconnect())

defineExpose({ follow })
</script>

<template>
  <div ref="scroller" class="p-thread" :class="{ 'is-compact': compact }" role="log" :aria-label="t('agent.thread.label')" @scroll.passive="onScroll">
    <div ref="column" class="p-thread__column">
      <slot v-if="!rows.length && !loading" name="empty" />

      <section v-for="turn in turns" :key="turn.key" class="p-tturn" :class="`p-tturn--${turn.speaker}`">
        <h2 v-if="turn.speaker === 'agent'" class="sr-only">{{ agentName }}</h2>

        <template v-for="item in turn.items" :key="item.key">
          <PAgentPendingTurn
            v-if="item.kind === 'pending'"
            :pending="item.pending"
            @retry="messages.resend(item.pending.conversationId, item.pending.localId)"
            @discard="messages.discard(item.pending.conversationId, item.pending.localId)"
          />

          <PAgentTools v-else-if="item.kind === 'tools'" :messages="item.messages" :live="item.live" />

          <PAgentTask
            v-else-if="item.kind === 'task'"
            :task="item.task"
            @pause="work.pause(item.task.id)"
            @resume="work.resume(item.task.id)"
            @cancel="work.cancel(item.task.id)"
          />

          <PAgentApproval
            v-else-if="messageShape(item.message) === 'approval' && work.approvalFor(item.message.id)?.state !== 'pending'"
            :approval="work.approvalFor(item.message.id)"
            :fallback="item.message.content"
          />

          <template v-else-if="messageShape(item.message) === 'approval'" />

          <PAgentReasoning v-else-if="messageShape(item.message) === 'reasoning'" :message="item.message" :text="text(item.message)" />

          <PAgentTurn
            v-else
            :message="item.message"
            :text="text(item.message)"
            :gap="messages.streams[item.message.id]?.gap"
            :online="online"
            :busy="replying !== null"
            :last="!working && item.message.id === lastMessage"
            :editable="!external && !working && replying === null"
            :save="(content: string) => messages.edit(item.message, content)"
            @retry="messages.retry(item.message)"
            @again="messages.send(item.message.conversation_id, t('agent.turn.againText'), [])"
          />
        </template>

        <PAgentReplyActions
          v-if="replies.get(turn.key)?.done"
          :markdown="replies.get(turn.key)!.markdown"
          :latest="turn.key === latest && !working"
          :at="turn.at"
        />
      </section>

      <PAgentWorking v-if="working" :working="working" :name="agentName" :external="external" :pausable="replying !== null" @pause="replying !== null && work.pause(replying)" />
    </div>

    <p class="sr-only" aria-live="polite">{{ messages.announcement }}</p>
  </div>
</template>
