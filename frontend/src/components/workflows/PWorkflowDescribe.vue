<script setup lang="ts">
/**
 * Describe a job in your own words: one field shaped like the chat's.
 * Sending it starts a conversation in which the agent drafts the
 * workflow; `sent` tells the page to open the draft when it arrives. An
 * agent that is missing or may not create says so under the field.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useAgentSession } from '@/composables/useAgentSession'
import { useAgentPanel } from '@/composables/usePanels'
import { t } from '@/i18n'
import { workflowDraft } from '@/utils/agent/researchTasks'

const emit = defineEmits<{ sent: [] }>()

const session = useAgentSession()
const panel = useAgentPanel()

const text = ref<string>('')
const busy = ref<boolean>(false)

/**
 * Why the agent cannot build one, when it cannot.
 */
const blocked = computed<string | null>(() => {
  const agent = session.agent.value

  if (!session.roster.loaded) {
    return null
  }

  if (!agent) {
    return t('workflows.describe.noAgent')
  }

  return agent.granted.workspace?.includes('create') ? null : t('workflows.describe.readOnly', { name: agent.display_name })
})

/**
 * Send it as a new conversation. An unsent draft of another new
 * conversation is put back afterwards, and a request that was not sent
 * leaves the open conversation and the words as they were.
 */
async function send(): Promise<void> {
  const wish = text.value.trim()

  if (!wish || busy.value || blocked.value) {
    return
  }

  const { composer, conversations } = session
  const before = conversations.activeId
  const kept = composer.drafts.new

  busy.value = true
  conversations.startNew()
  composer.clear('new')

  const sent = await session.submit(workflowDraft(wish).text).finally(() => (busy.value = false))

  if (kept) {
    composer.drafts = { ...composer.drafts, new: kept }
  }

  if (!sent) {
    conversations.select(before)

    return
  }

  text.value = ''
  emit('sent')

  if (panel.collapsed.value) {
    panel.toggle()
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
    event.preventDefault()
    void send()
  }
}
</script>

<template>
  <form class="p-wfd" @submit.prevent="send">
    <div class="p-wfd__field">
      <textarea v-model="text" rows="1" maxlength="2000" :aria-label="t('workflows.describe.label')" :placeholder="t('workflows.describe.placeholder')" @keydown="onKey" />
      <button type="submit" :disabled="!text.trim() || busy || Boolean(blocked)" :title="t('workflows.describe.send')" :aria-label="t('workflows.describe.send')">
        <PIcon name="arrow-up" :size="15" :stroke-width="2.2" />
      </button>
    </div>
    <p>{{ blocked ?? t('workflows.describe.hint') }}</p>
  </form>
</template>

<style scoped>
.p-wfd {
  margin-top: 24px;
}

.p-wfd__field {
  display: flex;
  align-items: flex-end;
  gap: 8px;
  padding: 8px;
  border-radius: var(--r-4);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-wfd__field:focus-within {
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-wfd textarea {
  flex: 1;
  min-width: 0;
  max-height: 160px;
  padding: 7px 4px 7px 12px;
  border: 0;
  outline: none;
  resize: none;
  field-sizing: content;
  background: transparent;
  font: inherit;
  font-size: var(--t-lg);
  line-height: 22px;
  color: var(--fg);
}

.p-wfd textarea::placeholder {
  color: var(--fg-faint);
}

.p-wfd button {
  flex-shrink: 0;
  width: 36px;
  height: 36px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--bg);
  background: var(--fg);
}

.p-wfd button:disabled {
  color: var(--fg-faint);
  background: var(--surface-3);
  cursor: default;
}

.p-wfd button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-wfd p {
  margin: 8px 0 0 20px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}
</style>
