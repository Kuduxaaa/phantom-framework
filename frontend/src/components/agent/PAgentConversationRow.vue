<script setup lang="ts">
/**
 * One conversation in the sidebar on a single line: the title and
 * a short faint time of the last activity ("4h"; the agent and full
 * time in the row's title), a red dot instead while it waits for an approval, a lock when sharing
 * is paused; right-click (or Shift+F10) to open it, rename it in place (also F2),
 * pin it, pause or resume context sharing, and archive or restore it
 * (`conversationMenu`).
 */

import { computed, nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { Conversation } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentRosterStore } from '@/stores/agentRoster'
import { agentTitle } from '@/utils/agent/sharing'
import { relative } from '@/utils/connections/expiry'
import { conversationMenu, type ConversationAction } from '@/utils/menus/conversation'

interface Props {
  conversation: Conversation
  current?:     boolean
  waiting?:     boolean
}

const props = withDefaults(defineProps<Props>(), {
  current: true,
  waiting: false,
})

const emit = defineEmits<{ open: [] }>()

const conversations = useAgentConversationsStore()
const roster = useAgentRosterStore()

const editing = ref<boolean>(false)
const name = ref<string>('')
const field = ref<HTMLInputElement | null>(null)

const agent = computed(() => roster.byId(props.conversation.agent_id))
const sub = computed<string>(() => [agentTitle(agent.value) ?? t('agent.conversation.agentRemoved'), props.conversation.last_message_at ? relative(props.conversation.last_message_at) : t('agent.conversation.noMessages')].join(' · '))

async function rename(): Promise<void> {
  name.value = props.conversation.title
  editing.value = true

  await nextTick()
  field.value?.select()
}

function open(): void {
  conversations.select(props.conversation.id)
  emit('open')
}

function run(action: ConversationAction): void {
  const conversation = props.conversation

  switch (action) {
    case 'open':    open(); break
    case 'rename':  void rename(); break
    case 'pin':     void conversations.update(conversation.id, { pinned: !conversation.pinned }); break
    case 'share':   void conversations.update(conversation.id, { share_context: !conversation.share_context }); break
    case 'archive': void conversations.update(conversation.id, { archived: !conversation.archived_at }); break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'F2') {
    event.preventDefault()
    void rename()
  }
}

function commit(): void {
  const next = name.value.trim()

  editing.value = false

  if (next && next !== props.conversation.title) {
    void conversations.update(props.conversation.id, { title: next })
  }
}
</script>

<template>
  <input
    v-if="editing"
    ref="field"
    v-model="name"
    class="p-conv-rename"
    :aria-label="t('agent.conversation.titleField')"
    maxlength="200"
    @keydown.enter.prevent="commit"
    @keydown.esc.prevent="editing = false"
    @blur="commit"
  />

  <ContextMenu v-else :modal="false">
    <ContextMenuTrigger as-child>
      <PNavRow :label="conversation.title" :title="sub" :active="current && conversations.activeId === conversation.id" class="p-convs__item" @click="open" @keydown="onKey">
        <template v-if="waiting || !conversation.share_context" #trailing>
          <PIcon v-if="!conversation.share_context" name="lock" :size="11" :title="t('agent.conversation.sharingPaused')" />
          <span v-if="waiting" class="p-conv-row__waiting"><span class="sr-only">{{ t('agent.approval.needed') }}</span></span>
        </template>
      </PNavRow>
    </ContextMenuTrigger>

    <PObjectMenu :items="conversationMenu(conversation)" :label="conversation.title" @pick="run" />
  </ContextMenu>
</template>

<style scoped>
.p-conv-row__waiting {
  display: block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--accent);
}

.p-conv-rename {
  width: 100%;
  height: 30px;
  padding: 0 8px;
  border-radius: var(--r-2);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  font-size: var(--t-base);
  color: var(--fg);
  outline: none;
}
</style>
