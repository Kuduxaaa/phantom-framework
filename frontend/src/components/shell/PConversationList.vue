<script setup lang="ts">
/**
 * The workspace's conversations in the sidebar, on every page: pinned first,
 * then the most recent, one line each. The search button in the heading
 * opens a filter over titles; Archived unfolds the archived ones. A
 * conversation opens in the Agent page.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import PAgentConversationRow from '@/components/agent/PAgentConversationRow.vue'
import { t } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentRosterStore } from '@/stores/agentRoster'
import { useAgentWorkStore } from '@/stores/agentWork'
import { useWorkspaceStore } from '@/stores/workspace'

const route = useRoute()
const router = useRouter()
const conversations = useAgentConversationsStore()
const roster = useAgentRosterStore()
const work = useAgentWorkStore()
const workspace = useWorkspaceStore()

const searching = ref<boolean>(false)
const showArchived = ref<boolean>(false)
const filter = ref<HTMLElement | null>(null)

const waiting = computed<Set<number | null>>(() => new Set(work.approvals.filter((item) => item.state === 'pending').map((item) => item.conversation_id)))
const items = computed(() => [...conversations.pinned, ...conversations.recent])

function open(): void {
  if (route.path !== '/agent') {
    void router.push('/agent')
  }
}

async function toggleSearch(): Promise<void> {
  searching.value = !searching.value

  if (!searching.value) {
    conversations.search = ''

    return
  }

  await nextTick()
  filter.value?.querySelector('input')?.focus()
}

/**
 * Read what the list shows, once a workspace is active.
 */
function load(): void {
  if (!workspace.ready) {
    return
  }

  if (!roster.loaded) {
    void roster.load()
  }

  if (!conversations.loaded) {
    void conversations.load()
  }

  if (!work.loaded) {
    void work.load()
  }
}

let timer: number | undefined

watch(() => conversations.search, () => {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => {
    void conversations.load()

    if (showArchived.value) {
      void conversations.loadArchived()
    }
  }, 250)
})

watch(showArchived, (shown) => shown && void conversations.loadArchived())
watch(() => workspace.ready, () => {
  showArchived.value = false
  void nextTick(load)
})
onMounted(load)
</script>

<template>
  <section v-if="workspace.ready" class="p-convs" :aria-label="t('agent.sidebar.title')">
    <header class="p-convs__head">
      <h2>{{ t('shell.sidebar.conversations') }}</h2>
      <button type="button" class="p-convs__search" :aria-label="t('agent.sidebar.search')" :title="t('agent.sidebar.search')" :aria-expanded="searching" @click="toggleSearch">
        <PIcon :name="searching ? 'close' : 'search'" :size="13" />
      </button>
    </header>

    <div v-if="searching" ref="filter" class="p-convs__filter">
      <PSearchInput v-model="conversations.search" :placeholder="t('agent.sidebar.search')" />
    </div>

    <PAgentConversationRow v-for="item in items" :key="item.id" :conversation="item" :current="route.path === '/agent'" :waiting="waiting.has(item.id)" @open="open" />

    <p v-if="conversations.loaded && !items.length" class="p-convs__none">
      {{ conversations.search ? t('agent.sidebar.nothingMatches') : t('agent.sidebar.noneYet') }}
    </p>

    <template v-if="items.length || showArchived || searching">
      <button type="button" class="p-convs__archived" :aria-expanded="showArchived" @click="showArchived = !showArchived">
        {{ t('agent.sidebar.archived') }}
        <PIcon name="chevron-down" :size="11" />
      </button>

      <template v-if="showArchived">
        <PAgentConversationRow v-for="item in conversations.archived" :key="item.id" :conversation="item" :current="route.path === '/agent'" @open="open" />
        <p v-if="!conversations.archived.length" class="p-convs__none">{{ t('agent.sidebar.nothingArchived') }}</p>
      </template>
    </template>
  </section>
</template>

<style scoped>
.p-convs :deep(.p-convs__item) {
  height: 36px;
  padding-inline: 10px;
  border-radius: var(--r-3);
}

.p-convs :deep(.p-nav-row__label) {
  font-size: var(--t-md);
  font-weight: 400;
  color: var(--fg-muted);
  text-overflow: clip;
  mask-image: linear-gradient(to right, #000 calc(100% - 24px), transparent);
}

.p-convs :deep(.p-convs__item:hover .p-nav-row__label),
.p-convs :deep(.p-convs__item.is-active .p-nav-row__label) {
  color: var(--fg);
}

.p-convs {
  margin-top: 24px;
}

.p-convs__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 32px;
  padding: 0 4px 0 10px;
}

.p-convs__head h2 {
  margin: 0;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-convs__search {
  width: 24px;
  height: 24px;
  display: grid;
  place-items: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
}

.p-convs__search:hover,
.p-convs__archived:hover {
  color: var(--fg);
}

.p-convs__filter {
  padding: 2px 2px 6px;
}

.p-convs__none {
  margin: 0;
  padding: 4px 10px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-convs__archived {
  display: flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  margin-top: 4px;
  padding: 0 10px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-convs__archived svg {
  transition: transform var(--dur-fast) var(--ease);
}

.p-convs__archived[aria-expanded='false'] svg {
  transform: rotate(-90deg);
}
</style>
