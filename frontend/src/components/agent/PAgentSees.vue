<script setup lang="ts">
/**
 * What the agent sees of this window, in one line ("Sees History ·
 * request #812 · 3 selected"), from the published workspace context,
 * with a labelled Sharing chip that pauses sharing for the open
 * conversation (agents read the context only through a conversation
 * that shares it). The `lead` slot goes before Sharing (the Agent
 * page puts its open work and agent status there), the `default` slot
 * after it (Navigate). `inline` drops the band's
 * padding and hairline, for a line inside the Agent page's header;
 * `hideSelf` leaves the line out while it would only say "Agent".
 */

import { computed } from 'vue'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useWorkspaceContextStore } from '@/stores/workspaceContext'
import { contextPieces, seesOnlyAgent } from '@/utils/agent/contextSummary'
import PAgentAccessChip from './PAgentAccessChip.vue'

interface Props {
  inline?:   boolean
  hideSelf?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  inline:   false,
  hideSelf: false,
})

const context = useWorkspaceContextStore()
const conversations = useAgentConversationsStore()

const sharing = computed<boolean>(() => conversations.active?.share_context ?? true)
const pieces = computed<string[]>(() => contextPieces(context.context))
const line = computed<string>(() => pieces.value.join(' · '))
const quiet = computed<boolean>(() => props.hideSelf && seesOnlyAgent(context.context))

const hint = computed<string>(() => {
  if (!conversations.active) {
    return t('agent.sees.hintNew')
  }

  return sharing.value
    ? t('agent.sees.hintOn')
    : t('agent.sees.hintOff')
})

function setSharing(value: boolean): void {
  if (conversations.active) {
    void conversations.update(conversations.active.id, { share_context: value })
  }
}
</script>

<template>
  <div class="p-sees" :class="{ 'is-paused': !sharing, 'is-inline': inline }">
    <p class="p-sees__line" :title="quiet ? undefined : sharing ? line : t('agent.sees.pausedTitle')">
      <template v-if="sharing && !quiet">
        <span class="p-sees__label">{{ t('agent.sees.label') }}</span>
        <span class="p-sees__what">{{ line }}</span>
      </template>
      <span v-else-if="!sharing" class="p-sees__label">{{ t('agent.sees.notShared') }}</span>
    </p>

    <span v-if="context.status === 'error'" class="p-sees__error" :title="context.error ?? ''">{{ t('agent.sees.notUpdated') }}</span>

    <span class="p-sees__chips">
      <slot name="lead" />
      <PAgentAccessChip
        :on="sharing"
        :label="sharing ? t('agent.sees.sharing') : t('agent.sees.paused')"
        :icon="sharing ? 'eye' : 'lock'"
        :hint="hint"
        :disabled="!conversations.active"
        warn
        @toggle="setSharing"
      />
      <slot />
    </span>
  </div>
</template>

<style scoped>
.p-sees {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 34px;
  padding: 0 12px 0 16px;
  container-type: inline-size;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-sees.is-inline {
  min-height: 0;
  padding: 0;
  box-shadow: none;
}

.p-sees__line {
  display: flex;
  align-items: baseline;
  gap: 6px;
  flex: 1;
  min-width: 0;
  margin: 0;
  white-space: nowrap;
}

.p-sees__label {
  flex-shrink: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sees__what {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-sees.is-paused .p-sees__label {
  overflow: hidden;
  text-overflow: ellipsis;
  flex-shrink: 1;
  color: var(--warn);
}

.p-sees__error {
  flex-shrink: 0;
  font-size: var(--t-xs);
  color: var(--err);
}

.p-sees__chips {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}
</style>
