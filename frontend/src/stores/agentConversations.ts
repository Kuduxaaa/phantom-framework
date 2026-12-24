/**
 * Conversations of the active vault, shared by the Agent page and the
 * agent panel: the list (pinned first, then by last message), the
 * archived ones on demand, search, and the conversation open in both
 * views. A new conversation starts as a draft with a chosen agent and is
 * created on its first message, so nothing empty is left behind.
 * `bridge.conversation` events keep every copy current. The open
 * conversation is remembered per vault for the tab's life, so a reload
 * reopens it.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { bridgeApi } from '@/api/resources'
import { realtime } from '@/api/realtime'
import type { Conversation, ConversationCreate, ConversationUpdate } from '@/api/bridgeTypes'
import { useAgentRosterStore } from './agentRoster'
import { useProvidersStore } from './providers'
import { useUiStore } from './ui'
import { useVaultsStore } from './vaults'

/**
 * Pinned first, then the most recent activity first.
 */
export function byRecency(left: Conversation, right: Conversation): number {
  if (left.pinned !== right.pinned) {
    return left.pinned ? -1 : 1
  }

  const at = (item: Conversation) => Date.parse(item.last_message_at ?? item.created_at ?? '') || 0

  return at(right) - at(left) || right.id - left.id
}

const OPEN_KEY = 'phantom.agent.open'

function remembered(vaultId: number | null): number | null {
  try {
    const value = Number(JSON.parse(sessionStorage.getItem(OPEN_KEY) ?? '{}')[String(vaultId)])

    return Number.isInteger(value) && value > 0 ? value : null
  } catch {
    return null
  }
}

function remember(vaultId: number | null, id: number | null): void {
  try {
    const saved = JSON.parse(sessionStorage.getItem(OPEN_KEY) ?? '{}')

    sessionStorage.setItem(OPEN_KEY, JSON.stringify({ ...saved, [String(vaultId)]: id }))
  } catch {
    return
  }
}

export const useAgentConversationsStore = defineStore('agentConversations', () => {
  const items = ref<Conversation[]>([])
  const archived = ref<Conversation[]>([])
  const search = ref<string>('')
  const loading = ref<boolean>(false)
  const loaded = ref<boolean>(false)

  let wanted = false
  const activeId = ref<number | null>(null)
  const draftAgentId = ref<string | null>(null)
  const draftModel = ref<string | null>(null)
  const draftChoice = ref<boolean | null>(null)

  const vaults = useVaultsStore()
  const roster = useAgentRosterStore()
  const providers = useProvidersStore()
  const ui = useUiStore()

  const all = computed<Conversation[]>(() => [...items.value, ...archived.value])
  const active = computed<Conversation | null>(() => all.value.find((item) => item.id === activeId.value) ?? null)
  const pinned = computed<Conversation[]>(() => items.value.filter((item) => item.pinned))
  const recent = computed<Conversation[]>(() => items.value.filter((item) => !item.pinned))

  const agentId = computed<string | null>(() => active.value?.agent_id ?? draftAgentId.value ?? roster.forVault[0]?.id ?? null)

  /**
   * Whether a new conversation runs without asking: the user's choice for
   * it, else on for a model that was given everything.
   */
  const draftBypass = computed<boolean>({
    get: () => draftChoice.value ?? providers.items.some((item) => item.agent_id === agentId.value && item.preset === 'full_access'),
    set: (value) => {
      draftChoice.value = value
    },
  })

  /**
   * Back to what the model's access says, for the next new conversation.
   */
  function resetDraft(): void {
    draftChoice.value = null
  }

  /**
   * Read the vault's conversations (matching the search).
   */
  async function load(): Promise<void> {
    const vaultId = vaults.activeId

    wanted = true

    if (!providers.loaded) {
      void providers.load()
    }

    if (vaultId === null) {
      items.value = []

      return
    }

    loading.value = true

    try {
      const page = await bridgeApi.conversations({ vault_id: vaultId, search: search.value.trim() || undefined, limit: 200 })

      items.value = page.items.sort(byRecency)

      if (!loaded.value && activeId.value === null) {
        const saved = remembered(vaultId)

        activeId.value = items.value.some((item) => item.id === saved) ? saved : null
      }

      loaded.value = true
    } catch (error) {
      ui.fail(error)
    } finally {
      loading.value = false
    }
  }

  /**
   * Read the archived conversations.
   */
  async function loadArchived(): Promise<void> {
    if (vaults.activeId === null) {
      return
    }

    try {
      archived.value = (await bridgeApi.conversations({ vault_id: vaults.activeId, archived: true, search: search.value.trim() || undefined, limit: 200 })).items
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Put a created or changed conversation where it belongs.
   */
  function upsert(conversation: Conversation): void {
    if (conversation.vault_id !== vaults.activeId || conversation.team_run_id) {
      return
    }

    items.value = items.value.filter((item) => item.id !== conversation.id)
    archived.value = archived.value.filter((item) => item.id !== conversation.id)

    if (conversation.archived_at) {
      archived.value = [conversation, ...archived.value]
    } else {
      items.value = [...items.value, conversation].sort(byRecency)
    }
  }

  /**
   * Create a conversation with an agent; the user's conversations share
   * the workspace context unless paused.
   */
  async function create(agent: string | null, title: string, extra: Pick<ConversationCreate, 'model' | 'confirm_sharing' | 'bypass_approvals'> = {}): Promise<Conversation> {
    const conversation = await bridgeApi.createConversation({ vault_id: vaults.activeId!, agent_id: agent, title: title.slice(0, 200) || undefined, ...extra })

    upsert(conversation)
    activeId.value = conversation.id

    return conversation
  }

  /**
   * Change a conversation (rename, pin, archive, context sharing,
   * running without approvals).
   */
  async function update(id: number, input: ConversationUpdate): Promise<void> {
    try {
      upsert(await bridgeApi.updateConversation(id, input))
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Open a conversation in the page and the panel.
   */
  function select(id: number | null): void {
    activeId.value = id
  }

  /**
   * Start a new conversation (a draft until its first message).
   */
  function startNew(agent: string | null = null): void {
    activeId.value = null
    resetDraft()
    draftAgentId.value = agent ?? draftAgentId.value
  }

  /**
   * Note a message's arrival, so the list order follows activity.
   */
  function touch(conversationId: number, seq: number, at: string | null): void {
    const conversation = items.value.find((item) => item.id === conversationId)

    if (conversation && seq > conversation.last_seq) {
      upsert({ ...conversation, last_seq: seq, last_message_at: at ?? conversation.last_message_at })
    }
  }

  watch(activeId, (id) => loaded.value && remember(vaults.activeId, id))

  realtime.on('bridge.conversation', (message) => {
    const conversation = message.data?.conversation as Conversation | undefined

    if (conversation) {
      upsert(conversation)
    }
  })

  realtime.on('reconnected', () => loaded.value && void load())

  watch(() => vaults.activeId, () => {
    const reload = wanted

    items.value = []
    archived.value = []
    activeId.value = null
    resetDraft()
    loaded.value = false

    if (reload) {
      void load()
    }
  })

  return {
    items, archived, search, loading, loaded, activeId, draftAgentId, draftModel, draftChoice, draftBypass, active, pinned, recent, agentId,
    load, loadArchived, create, update, select, startNew, resetDraft, touch, upsert,
  }
})
