<script setup lang="ts">
/**
 * The open conversation with its composer, the same in the Agent page
 * and the panel (`compact` there): the start of a new conversation (on
 * the page its question and the composer sit together in the middle, with
 * a few first things to ask until there is a conversation), the
 * honest empty state when no agent works in the workspace, the rows, the
 * approvals that wait for the user right over the composer, and the
 * composer that sends, stops and keeps the draft (an archived
 * conversation offers Restore instead). Before a provider conversation
 * shares anything, the confirmation card shows what it will receive.
 */

import { computed, ref, watch } from 'vue'
import { useAgentSession } from '@/composables/useAgentSession'
import { t } from '@/i18n'
import { useAgentWorkStore } from '@/stores/agentWork'
import { isProviderAgent } from '@/utils/agent/sharing'
import PAgentApproval from './PAgentApproval.vue'
import PAgentComposer from './PAgentComposer.vue'
import PAgentEmpty from './PAgentEmpty.vue'
import PAgentFirst from './PAgentFirst.vue'
import PAgentShareConfirm from './PAgentShareConfirm.vue'
import PAgentStart from './PAgentStart.vue'
import PAgentStartNote from './PAgentStartNote.vue'
import PAgentThread from './PAgentThread.vue'

interface Props {
  compact?: boolean
}

withDefaults(defineProps<Props>(), {
  compact: false,
})

const session = useAgentSession()
const work = useAgentWorkStore()

const composer = ref<InstanceType<typeof PAgentComposer> | null>(null)
const thread = ref<InstanceType<typeof PAgentThread> | null>(null)

const agentName = computed<string>(() => session.agent.value?.display_name ?? t('agent.composer.theAgent'))
const noAgents = computed<boolean>(() => session.roster.loaded && !session.roster.forWorkspace.length && !session.active.value)

const fresh = computed<boolean>(() => !session.rows.value.length && !session.loading.value)
const first = computed<boolean>(() => fresh.value && session.conversations.loaded && !session.conversations.items.length)
const waiting = computed(() => work.approvals.filter((item) => item.state === 'pending' && item.conversation_id !== null && item.conversation_id === session.conversations.activeId))

const refused = ref<boolean>(false)

watch([() => session.conversations.activeId, session.running], () => {
  refused.value = false
})

/**
 * Answer a request. After a denial the next one also offers to stop.
 */
function decide(approvalId: number, decision: 'approve' | 'deny'): void {
  refused.value = decision === 'deny'
  void work.decide(approvalId, decision)
}

async function submit(text: string): Promise<void> {
  if (await session.submit(text)) {
    void thread.value?.follow(true)
  }
}

/**
 * Approve this call and let the conversation run without asking.
 */
async function allowAlways(approvalId: number): Promise<void> {
  const id = session.conversations.activeId

  if (id !== null) {
    await session.conversations.update(id, { bypass_approvals: true })
  }

  await work.decide(approvalId, 'approve')
}

defineExpose({ focus: () => composer.value?.focus() })
</script>

<template>
  <div class="p-agent-ws" :class="{ 'is-fresh': fresh && !compact && !noAgents }">
    <PAgentEmpty v-if="noAgents" :compact="compact" />

    <template v-else>
      <PAgentThread
        ref="thread"
        :rows="session.rows.value"
        :agent-name="agentName"
        :online="session.online.value"
        :external="session.agent.value?.connection_type !== 'provider'"
        :loading="session.loading.value"
        :compact="compact"
      >
        <template #empty>
          <PAgentStart :agent="session.agent.value" :compact="compact" />
        </template>
      </PAgentThread>

      <div v-if="waiting.length" class="p-agent-ws__waiting" :class="{ 'is-compact': compact }">
        <PAgentApproval v-for="item in waiting" :key="item.id" :approval="item" :fallback="item.operation" :always="isProviderAgent(session.agent.value)" :stop="refused" @decide="(decision) => decide(item.id, decision)" @always="allowAlways(item.id)" @stop="session.stop" />
      </div>

      <p v-if="session.active.value?.archived_at" class="p-agent-ws__archived">
        {{ t('agent.conversation.archived') }}
        <button type="button" @click="session.conversations.update(session.active.value.id, { archived: false })">{{ t('agent.conversation.restore') }}</button>
      </p>

      <template v-else>
        <PAgentShareConfirm :class="{ 'is-compact': compact }" />

        <PAgentComposer
          ref="composer"
          :running="session.running.value"
          :agent-name="agentName"
          :compact="compact"
          @submit="submit"
          @stop="session.stop"
        >
          <template v-if="fresh" #hint><PAgentStartNote :agent="session.agent.value" /></template>
        </PAgentComposer>

        <PAgentFirst v-if="first && !compact" />
      </template>
    </template>
  </div>
</template>

<style scoped>
.p-agent-ws.is-fresh {
  justify-content: center;
  padding-bottom: 12vh;
}

.p-agent-ws.is-fresh :deep(.p-thread) {
  flex: 0 1 auto;
}

.p-agent-ws.is-fresh :deep(.p-thread__column) {
  min-height: 0;
  padding-bottom: 26px;
}

.p-agent-ws__waiting {
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
  max-width: 728px;
  max-height: 55vh;
  overflow-y: auto;
  margin: 0 auto;
  padding: 0 24px 8px;
}

.p-agent-ws__waiting.is-compact {
  padding: 0 12px 8px;
}

@media (max-width: 639.98px) {
  .p-agent-ws__waiting {
    padding: 0 10px 8px;
  }
}

.p-agent-ws__archived {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  margin: 0 0 18px;
  font-size: 12.5px;
  color: var(--fg-subtle);
}

.p-agent-ws__archived button {
  font-weight: 500;
  color: var(--fg);
  text-decoration: underline;
  text-decoration-color: var(--line-strong);
  text-underline-offset: 3px;
}

.p-agent-ws {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
</style>
