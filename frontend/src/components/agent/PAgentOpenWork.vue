<script setup lang="ts">
/**
 * The open conversation's open work as a small header indicator: shown
 * only while tasks run ("1 running") or approvals wait ("1 waiting"),
 * opening a popover that lists them.
 * A task stopped at an approval counts once, as the approval.
 * The tasks and approval cards themselves stay inline in the thread.
 */

import { computed } from 'vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import { t, tn } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentWorkStore } from '@/stores/agentWork'
import { taskLine } from '@/utils/agent/activity'
import { maskText } from '@/utils/secrets'

const conversations = useAgentConversationsStore()
const work = useAgentWorkStore()

const waiting = computed(() => work.approvals.filter((item) => item.state === 'pending' && item.conversation_id === conversations.activeId))
const open = computed(() => work.openTasksOf(conversations.activeId).filter((task) => !waiting.value.length || task.state !== 'awaiting_approval'))
const count = computed<number>(() => open.value.length + waiting.value.length)
</script>

<template>
  <Popover v-if="conversations.activeId !== null && count">
    <PopoverTrigger as-child>
      <button type="button" class="p-open-work" :aria-label="tn('agent.openWork.aria', count)">
        <PRunningPulse />
        {{ waiting.length ? tn('agent.openWork.count', waiting.length) : tn('agent.openWork.running', open.length) }}
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" class="p-open-work__pop w-80">
      <h3>{{ t('agent.openWork.title') }}</h3>
      <ul>
        <li v-for="item in waiting" :key="`a${item.id}`" class="is-approval">{{ t('agent.openWork.approval', { operation: maskText(item.operation) }) }}</li>
        <li v-for="task in open" :key="task.id">{{ maskText(task.action) }} · {{ taskLine(task) }}</li>
      </ul>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-open-work {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  height: 28px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  white-space: nowrap;
}

.p-open-work:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-open-work:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-open-work__pop h3 {
  margin: 6px 8px 6px;
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-open-work__pop ul {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0 8px 8px;
  list-style: none;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-open-work__pop li.is-approval {
  color: var(--accent-hover);
}
</style>
