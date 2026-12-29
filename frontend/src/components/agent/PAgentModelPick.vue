<script setup lang="ts">
/**
 * Who answers, as one word inside the composer: the model of a provider
 * conversation, or the name of an external agent. The menu lists the
 * provider's models by name with a check on the one in use (discovered
 * once when the button appears; the id and context window are the row's
 * tooltip) and, in a new conversation, the workspace's other agents. A search
 * field appears when the list is long, and the arrow keys move from it
 * into the list. A new conversation keeps the choice as a draft; an
 * existing one saves it at once and the next turn uses it.
 */

import { computed, nextTick, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import type { AgentRead } from '@/api/connectionsTypes'
import { useArrowNavigation } from '@/composables/useArrowNavigation'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { statusLabel, useAgentRosterStore } from '@/stores/agentRoster'
import { useProvidersStore } from '@/stores/providers'
import { contextSize, filterModels, modelName } from '@/utils/agent/models'

const LONG = 8

const conversations = useAgentConversationsStore()
const providers = useProvidersStore()
const roster = useAgentRosterStore()

const agent = computed<AgentRead | null>(() => roster.byId(conversations.agentId) ?? null)
const others = computed<AgentRead[]>(() => (conversations.active || (roster.forWorkspace.length < 2 && agent.value) ? [] : roster.forWorkspace))

const open = ref<boolean>(false)
const loading = ref<boolean>(false)
const failed = ref<string | null>(null)
const query = ref<string>('')
const list = ref<HTMLElement | null>(null)
const search = ref<HTMLInputElement | null>(null)

const providerId = computed<number | null>(() => agent.value?.provider?.id ?? null)
const current = computed<string | null>(() => conversations.active?.model ?? conversations.draftModel ?? agent.value?.provider?.model ?? null)
const models = computed(() => (providerId.value === null ? [] : providers.models[providerId.value] ?? []))
const shown = computed(() => filterModels(models.value, query.value))
const label = computed<string>(() => {
  if (providerId.value === null) {
    return agent.value?.display_name ?? t('agent.picker.none')
  }

  return modelName(models.value.find((model) => model.id === current.value), current.value) ?? t('agent.model.choose')
})
/**
 * The whole name, which the button may cut, and the id when it differs.
 */
const hover = computed<string>(() => {
  const base = providerId.value !== null && current.value && current.value !== label.value ? `${label.value} (${current.value})` : label.value

  return locality.value ? `${base} · ${locality.value}` : base
})

/**
 * Where this provider's model runs, so a model whose name reads "(web)"
 * is not mistaken for one your traffic leaves the machine to reach.
 */
const locality = computed<string | null>(() => {
  if (providerId.value === null) {
    return null
  }

  return t(agent.value?.provider?.mode === 'local' ? 'agent.model.local' : 'agent.model.remote')
})
const fixed = computed<boolean>(() => providerId.value === null && !others.value.length)

useArrowNavigation(list, 'button.p-model__item')

watch(providerId, (id) => {
  if (id !== null && !models.value.length) {
    void providers.discover(id).catch(() => undefined)
  }
}, { immediate: true })

/**
 * List the provider's models (cached unless `force`).
 */
async function discover(force = false): Promise<void> {
  if (providerId.value === null) {
    return
  }

  loading.value = true
  failed.value = null

  try {
    await providers.discover(providerId.value, force)
  } catch (error) {
    failed.value = error instanceof Error ? error.message : t('agent.model.couldNotList')
  } finally {
    loading.value = false
  }
}

async function toggled(value: boolean): Promise<void> {
  open.value = value
  query.value = ''

  if (!value) {
    return
  }

  if (!models.value.length) {
    await discover()
  }

  await nextTick()
  search.value?.focus()
}

/**
 * Use a model for this conversation.
 */
function choose(model: string): void {
  if (conversations.active) {
    void conversations.update(conversations.active.id, { model })
  } else {
    conversations.draftModel = model
  }

  open.value = false
}

/**
 * Start the new conversation with another agent; its own models are
 * listed next.
 */
function talkTo(id: string): void {
  conversations.draftAgentId = id
  conversations.draftModel = null
  open.value = false
}

/**
 * The parts of a model's row that are only shown on hover.
 */
function details(model: { id: string; context_limit?: number | null }): string {
  const size = contextSize(model.context_limit ?? null)

  return size ? `${model.id}, ${t('agent.model.context', { size })}` : model.id
}

/**
 * Arrow down from the field moves into the list; Enter takes the first
 * match.
 */
function fromSearch(event: KeyboardEvent): void {
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    list.value?.querySelector<HTMLElement>('button.p-model__item')?.focus()
  } else if (event.key === 'Enter' && shown.value[0]) {
    event.preventDefault()
    choose(shown.value[0].id)
  }
}
</script>

<template>
  <Popover :open="open" @update:open="toggled">
    <PopoverTrigger as-child :disabled="fixed">
      <button type="button" class="p-model" :class="{ 'is-open': open }" :aria-label="t('agent.model.aria', { name: label })" :title="hover">
        <PIcon v-if="locality" :name="agent?.provider?.mode === 'local' ? 'cpu' : 'globe'" :size="12" class="p-model__at" />
        <span class="p-model__name">{{ label }}</span>
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" side="top" :side-offset="10" class="p-model__pop">
      <template v-if="providerId !== null">
        <label v-if="models.length > LONG" class="p-model__search">
          <PIcon name="search" :size="14" />
          <input ref="search" v-model="query" type="text" :placeholder="t('agent.model.search')" :aria-label="t('agent.model.search')" spellcheck="false" @keydown="fromSearch">
        </label>
        <p v-else class="p-model__label">{{ t('agent.model.select') }}</p>

        <div ref="list" class="p-model__list" role="listbox" :aria-label="t('agent.model.select')">
          <p v-if="loading && !models.length" class="p-model__note">{{ t('agent.model.listing') }}</p>
          <p v-else-if="failed" class="p-model__note is-error">{{ failed }}</p>
          <p v-else-if="!models.length" class="p-model__note">{{ t('agent.model.none') }}</p>
          <p v-else-if="!shown.length" class="p-model__note">{{ t('agent.model.noMatch') }}</p>

          <button v-for="model in shown" :key="model.id" type="button" role="option" class="p-model__item" :aria-selected="model.id === current" :title="details(model)" @click="choose(model.id)">
            <span>{{ modelName(model) }}</span>
            <PIcon v-if="model.id === current" name="check" :size="15" />
          </button>
        </div>

        <p v-if="locality" class="p-model__where">
          <PIcon :name="agent?.provider?.mode === 'local' ? 'cpu' : 'globe'" :size="12" />
          {{ locality }}
        </p>
      </template>

      <template v-if="others.length">
        <hr v-if="providerId !== null" class="p-model__rule">
        <p class="p-model__label">{{ t('agent.picker.talkTo') }}</p>
        <div class="p-model__list" role="listbox" :aria-label="t('agent.picker.choose')">
          <button v-for="item in others" :key="item.id" type="button" role="option" class="p-model__item" :aria-selected="item.id === conversations.agentId" :title="statusLabel(item.status)" @click="talkTo(item.id)">
            <span>{{ item.display_name }}</span>
            <PIcon v-if="item.id === conversations.agentId" name="check" :size="15" />
          </button>
        </div>
      </template>

      <template v-if="providerId !== null">
        <hr class="p-model__rule">
        <button type="button" class="p-model__item is-quiet" :disabled="loading" @click="discover(true)">
          <span>{{ t('agent.model.refresh') }}</span>
          <PIcon name="refresh" :size="14" :class="{ 'is-spinning': loading }" />
        </button>
      </template>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-model {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 36px;
  max-width: 150px;
  padding: 0 10px;
  overflow: hidden;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
  transition:
    background-color var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease);
}

.p-model__at {
  flex: 0 0 auto;
  color: var(--fg-faint);
}

.p-model__name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-model:hover:not(:disabled),
.p-model.is-open {
  background: var(--active);
  color: var(--fg);
}

.p-model:disabled {
  cursor: default;
}

.p-model:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

:global(.p-model__pop) {
  width: 280px;
  padding: 6px;
  border-radius: var(--r-4);
}

.p-model__label {
  margin: 0;
  padding: 6px 10px 4px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-model__search {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 36px;
  padding: 0 10px;
  color: var(--fg-faint);
}

.p-model__search input {
  flex: 1;
  min-width: 0;
  border: 0;
  background: transparent;
  font-size: var(--t-md);
  color: var(--fg);
  outline: none;
}

.p-model__list {
  display: flex;
  flex-direction: column;
  max-height: min(320px, 50vh);
  overflow-y: auto;
}

.p-model__note {
  margin: 0;
  padding: 8px 10px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-model__where {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 2px 4px 0;
  padding: 7px 8px 3px;
  border-top: 1px solid var(--line);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-model__note.is-error {
  color: var(--err);
}

.p-model__item {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  width: 100%;
  height: 36px;
  padding: 0 10px;
  border-radius: var(--r-3);
  font-size: var(--t-md);
  text-align: left;
  color: var(--fg);
}

.p-model__item span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-model__item svg {
  flex-shrink: 0;
}

.p-model__item:hover,
.p-model__item:focus-visible {
  background: var(--active);
  outline: none;
}

.p-model__item.is-quiet {
  color: var(--fg-muted);
}

.p-model__rule {
  height: 1px;
  margin: 6px 10px;
  border: 0;
  background: var(--line);
}

.is-spinning {
  animation: p-model-spin 0.9s linear infinite;
}

@keyframes p-model-spin {
  to {
    transform: rotate(360deg);
  }
}

@media (prefers-reduced-motion: reduce) {
  .is-spinning {
    animation: none;
  }
}
</style>
