<script setup lang="ts">
/**
 * The approvals entry of the composer's + menu: whether a provider
 * conversation asks before it changes anything: the
 * default asks for each call; Bypass runs what the agent is granted at
 * once, scans and attacks included. Scope, engagement limits and the
 * emergency stop hold either way. It is kept per conversation; a new one
 * starts by asking, unless the model was given everything and the user
 * has not chosen to be asked.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenuItem, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger } from '@/components/ui/dropdown-menu'
import { t, tn } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentWorkStore } from '@/stores/agentWork'
import { useProvidersStore } from '@/stores/providers'
import { toolLabel } from '@/utils/agent/toolNames'

const conversations = useAgentConversationsStore()
const providers = useProvidersStore()
const work = useAgentWorkStore()

const bypass = computed<boolean>(() => (conversations.active ? conversations.active.bypass_approvals === true : conversations.draftBypass))

/**
 * What the model may still do while approvals are required: the calls the user allowed
 * for good in its settings. A model given everything has none.
 */
const standing = computed<number>(() => {
  const provider = providers.items.find((item) => item.agent_id === conversations.agentId)

  return provider && provider.preset !== 'full_access' ? provider.auto_approve.length : 0
})

const allowed = computed<string>(() => (conversations.active ? work.standing.map(toolLabel).join(', ') : ''))

const MODES = [
  { key: 'ask',    on: false },
  { key: 'bypass', on: true },
] as const

/**
 * Set how the conversation asks. Required asks for everything again.
 */
async function choose(on: boolean): Promise<void> {
  if (conversations.active) {
    const id = conversations.active.id

    await conversations.update(id, { bypass_approvals: on })
    await work.loadStanding(id)
  } else {
    conversations.draftBypass = on
  }
}
</script>

<template>
  <DropdownMenuSub>
    <DropdownMenuSubTrigger>
      <PIcon name="shield" :size="14" />
      {{ t('agent.mode.title') }}
      <span class="p-mode__now">{{ t(bypass ? 'agent.mode.bypass' : 'agent.mode.ask') }}</span>
    </DropdownMenuSubTrigger>
    <DropdownMenuSubContent class="w-72">
      <DropdownMenuItem v-for="mode in MODES" :key="mode.key" @select="choose(mode.on)">
        <span class="p-mode__text">
          <strong>{{ t(`agent.mode.${mode.key}`) }}</strong>
          <span>{{ t(`agent.mode.${mode.key}Hint`) }}{{ !mode.on && standing ? ` ${tn('agent.mode.standing', standing)}` : '' }}{{ !mode.on && !bypass && allowed ? ` ${t('agent.mode.allowed', { tools: allowed })}` : '' }}</span>
        </span>
        <PIcon v-if="mode.on === bypass" name="check" :size="14" />
      </DropdownMenuItem>
    </DropdownMenuSubContent>
  </DropdownMenuSub>
</template>

<style scoped>
.p-mode__now {
  margin-left: auto;
  font-weight: 400;
  white-space: nowrap;
  color: var(--fg-faint);
}

.p-mode__text {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-mode__text strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-mode__text span {
  font-size: var(--t-sm);
  line-height: 1.4;
  color: var(--fg-faint);
}
</style>
