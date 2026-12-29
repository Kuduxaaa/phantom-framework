<script setup lang="ts">
/**
 * Token budget of a provider conversation, quietly in the Agent page
 * head: tokens used today against the provider's daily budget and in
 * this conversation against the per-conversation one (usage as the
 * provider reported it). Shown only when the provider has a budget;
 * the full usage, with estimated cost, is in Settings.
 */

import { computed, ref, watch } from 'vue'
import { providersApi } from '@/api/resources'
import type { Provider } from '@/api/providerTypes'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { budgetLine, budgetTone } from '@/utils/agent/budget'

const conversations = useAgentConversationsStore()

const provider = ref<Provider | null>(null)
const today = ref<number>(0)
const spent = ref<number>(0)

const providerId = computed<number | null>(() => {
  const value = conversations.active?.provider_id

  return value ? Number(value) : null
})

async function load(): Promise<void> {
  const id = providerId.value
  const conversation = conversations.active

  if (id === null || !conversation) {
    provider.value = null
    return
  }

  try {
    const [detail, day, year] = await Promise.all([providersApi.get(id), providersApi.usage(1, id), providersApi.usage(365, id)])
    const row = year.by_conversation.find((item) => item.key === String(conversation.id))

    provider.value = detail
    today.value = day.totals.input_tokens + day.totals.output_tokens
    spent.value = row ? row.input_tokens + row.output_tokens : 0
  } catch {
    provider.value = null
  }
}

watch(() => [providerId.value, conversations.active?.id, conversations.active?.last_seq], () => void load(), { immediate: true })

const line = computed<string | null>(() => (provider.value ? budgetLine(today.value, provider.value.budget_daily_tokens, spent.value, provider.value.budget_conversation_tokens) : null))
const tone = computed<string>(() => (provider.value ? budgetTone(today.value, provider.value.budget_daily_tokens, spent.value, provider.value.budget_conversation_tokens) : ''))
</script>

<template>
  <span v-if="line" class="p-agent-budget" :class="tone" :title="`Token budget of ${provider?.display_name ?? 'the provider'}; full usage in Settings`">{{ line }}</span>
</template>

<style scoped>
.p-agent-budget {
  font-family: var(--font-sans);
  font-variant-numeric: tabular-nums;
  font-size: var(--t-xs);
  color: var(--fg-faint);
  white-space: nowrap;
}

.p-agent-budget.is-near {
  color: var(--warn, var(--accent));
}

.p-agent-budget.is-over {
  color: var(--err);
}
</style>
