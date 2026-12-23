<script setup lang="ts">
/**
 * The evidence panel of the open conversation, a header indicator
 * ("Evidence · 4", warning when a citation is missing) opening a list of
 * every object the conversation rests on: what the agent's replies cite,
 * checked against the vault (missing ones first), and what you attached.
 * Each entry opens its object, like a reference chip.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import type { BridgeRef } from '@/api/bridgeTypes'
import type { NoteLink } from '@/api/notesTypes'
import { useOpenRef } from '@/composables/useOpenRef'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentMessagesStore } from '@/stores/agentMessages'
import { checkEvidence } from '@/utils/agent/evidence'
import { ledger, repliesOf, type LedgerEntry } from '@/utils/agent/evidenceLedger'

const conversations = useAgentConversationsStore()
const store = useAgentMessagesStore()
const open = useOpenRef()

const checked = ref<NoteLink[][]>([])

const messages = computed(() => (conversations.activeId === null ? [] : store.byConversation[conversations.activeId] ?? []))
const replies = computed(() => repliesOf(messages.value))
const entries = computed<LedgerEntry[]>(() => ledger(checked.value, messages.value))
const missing = computed<number>(() => entries.value.filter((entry) => entry.exists === false).length)

watch(replies, async (list) => {
  try {
    checked.value = await Promise.all(list.map((message) => checkEvidence(message.vault_id, message.id, message.content)))
  } catch {
    checked.value = []
  }
}, { immediate: true })

function state(entry: LedgerEntry): string {
  if (entry.exists === false) return t('agent.evidencePanel.missing')
  if (entry.cited) return t('agent.evidencePanel.cited', { count: entry.cited })

  return t('agent.evidencePanel.attached')
}
</script>

<template>
  <Popover v-if="conversations.activeId !== null && entries.length">
    <PopoverTrigger as-child>
      <button type="button" class="p-evidence-panel" :data-missing="missing > 0" :aria-label="t('agent.evidencePanel.aria', { count: entries.length, missing })">
        <PIcon :name="missing ? 'close' : 'check'" :size="11" />
        {{ t('agent.evidencePanel.count', { count: entries.length }) }}
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" class="p-evidence-panel__pop w-96">
      <h3>{{ t('agent.evidencePanel.title') }}</h3>
      <p class="p-evidence-panel__lead">{{ t('agent.evidencePanel.lead') }}</p>
      <ul>
        <li v-for="entry in entries" :key="entry.key">
          <button type="button" :data-exists="entry.exists" @click="open({ kind: entry.kind, id: entry.id } as BridgeRef)">
            <span class="p-evidence-panel__label">{{ entry.label }}</span>
            <span class="p-evidence-panel__state">{{ state(entry) }}</span>
          </button>
        </li>
      </ul>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-evidence-panel {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 11.5px;
  font-weight: 500;
  color: var(--fg-muted);
  white-space: nowrap;
}

.p-evidence-panel[data-missing='true'] {
  color: var(--warn-text, var(--fg));
}

.p-evidence-panel:hover {
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-evidence-panel:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-evidence-panel__pop h3 {
  margin: 6px 8px 2px;
  font-size: 11px;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-evidence-panel__lead {
  margin: 0 8px 8px;
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--fg-faint);
}

.p-evidence-panel__pop ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  max-height: 320px;
  margin: 0;
  padding: 0;
  overflow: auto;
  list-style: none;
}

.p-evidence-panel__pop li button {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 6px 8px;
  border-radius: var(--r-1);
  text-align: left;
  font-size: 12.5px;
  color: var(--fg);
}

.p-evidence-panel__pop li button:hover {
  background: var(--hover);
}

.p-evidence-panel__pop li button[data-exists='false'] .p-evidence-panel__label {
  color: var(--fg-muted);
  text-decoration: line-through;
}

.p-evidence-panel__label {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-evidence-panel__state {
  flex-shrink: 0;
  font-size: 11px;
  color: var(--fg-faint);
}

.p-evidence-panel__pop li button[data-exists='false'] .p-evidence-panel__state {
  color: var(--warn-text, var(--fg));
}
</style>
