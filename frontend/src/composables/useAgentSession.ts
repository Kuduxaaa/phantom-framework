/**
 * The conversation open in the Agent page and the agent panel, from the
 * shared stores: loading what is needed once, the rows to draw, whether
 * a reply is streaming or work is running, and sending (a new
 * conversation is created by its first message, its draft moves with
 * it; a provider conversation first confirms what it shares). Both
 * views call this, so they show and drive the same state.
 */

import { computed, onMounted, watch } from 'vue'
import { providersApi } from '@/api/resources'
import type { BridgeRef, Conversation } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentMessagesStore } from '@/stores/agentMessages'
import { isOnline, useAgentRosterStore } from '@/stores/agentRoster'
import { useAgentShareStore } from '@/stores/agentShare'
import { useAgentWorkStore } from '@/stores/agentWork'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { messageRefs } from '@/utils/agent/refs'
import { confirmReason, isProviderAgent, onlyUploads, sensitiveRefs } from '@/utils/agent/sharing'
import { timeline, titleFrom, type TimelineRow } from '@/utils/agent/timeline'

export function useAgentSession() {
  const roster = useAgentRosterStore()
  const conversations = useAgentConversationsStore()
  const messages = useAgentMessagesStore()
  const work = useAgentWorkStore()
  const composer = useAgentComposerStore()
  const ui = useUiStore()
  const share = useAgentShareStore()
  const vaults = useVaultsStore()

  const active = computed<Conversation | null>(() => conversations.active)
  const agent = computed(() => roster.byId(conversations.agentId))
  const online = computed<boolean>(() => isOnline(agent.value))

  const rows = computed<TimelineRow[]>(() => {
    const id = conversations.activeId

    if (id === null) {
      return []
    }

    return timeline(messages.byConversation[id] ?? [], work.tasksOf(id), messages.pending[id] ?? [])
  })

  const streaming = computed<boolean>(() => rows.value.some((row) => row.kind === 'message' && row.message.streaming))
  const running = computed<boolean>(() => conversations.activeId !== null && work.openTasksOf(conversations.activeId).length > 0)
  const loading = computed<boolean>(() => conversations.activeId !== null && Boolean(messages.loading[conversations.activeId]) && !rows.value.length)

  onMounted(() => {
    if (!roster.loaded) {
      void roster.load()
    }

    if (!conversations.loaded) {
      void conversations.load()
    }

    if (!work.loaded) {
      void work.load()
    }
  })

  watch(() => conversations.activeId, (id) => id !== null && void messages.ensure(id), { immediate: true })

  /**
   * For a model provider: show what will be shared and wait for the
   * user when sensitive references are attached. Files uploaded into
   * the message were shared by uploading them.
   *
   * Returns:
   *   Whether to send, and whether sensitive references were approved.
   */
  async function confirmSharing(refs: BridgeRef[]): Promise<{ send: boolean; sensitive: boolean }> {
    const provider = agent.value?.provider
    const reason = confirmReason(active.value, refs)

    if (!provider || !isProviderAgent(agent.value) || reason === null || vaults.activeId === null) {
      return { send: true, sensitive: false }
    }

    if (onlyUploads(refs, composer.draft.refs)) {
      return { send: true, sensitive: true }
    }

    try {
      const preview = await providersApi.preview(provider.id, {
        vault_id:        vaults.activeId,
        conversation_id: active.value?.id ?? null,
        refs:            refs.map(({ kind, id }) => ({ kind, id })),
        share_context:   active.value?.share_context ?? true,
      })

      const confirmed = await share.ask({ preview, reason })

      return { send: confirmed, sensitive: confirmed && sensitiveRefs(refs).length > 0 }
    } catch (error) {
      ui.fail(error)

      return { send: false, sensitive: false }
    }
  }

  /**
   * Send the draft; creates the conversation first when it is new. A
   * provider conversation confirms what it shares first.
   */
  async function submit(text: string): Promise<boolean> {
    const refs = messageRefs(composer.draft.refs, text)

    if (!text.trim() && !refs.length) {
      return false
    }

    const sharing = await confirmSharing(refs)

    if (!sharing.send) {
      return false
    }

    let id = conversations.activeId

    if (id !== null && isProviderAgent(agent.value) && !active.value?.sharing_confirmed_at) {
      await conversations.update(id, { confirm_sharing: true })
    }

    if (id === null) {
      if (!conversations.agentId) {
        ui.notify(t('agent.toasts.connectFirst'), 'danger')

        return false
      }

      try {
        const extra = isProviderAgent(agent.value) ? { confirm_sharing: true, model: conversations.draftModel, bypass_approvals: conversations.draftChoice ?? undefined } : {}
        const created = await conversations.create(conversations.agentId, titleFrom(text), extra)

        conversations.draftModel = null
        conversations.resetDraft()

        composer.adopt(created.id)
        messages.byConversation[created.id] = []
        id = created.id
      } catch (error) {
        ui.fail(error)

        return false
      }
    }

    composer.clear(String(id))
    await messages.send(id, text.trim(), refs, sharing.sensitive)

    return true
  }

  /**
   * Stop the conversation's running work.
   */
  function stop(): void {
    if (conversations.activeId !== null) {
      void work.stop(conversations.activeId)
    }
  }

  return { roster, conversations, messages, work, composer, active, agent, online, rows, streaming, running, loading, submit, stop }
}
