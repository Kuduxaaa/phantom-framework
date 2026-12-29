/**
 * Messages of the conversations open in the Agent page or panel, kept in
 * one place so both views show the same stream.
 *
 * - History is read by `seq` (`after_seq`); a live message past the next
 *   expected `seq`, or a reconnect, fetches what was missed.
 * - Streaming replies are assembled from `bridge.delta` by offset and
 *   replaced by the stored text on `message.completed`.
 * - Each send has one `Idempotency-Key`; a send that never reached
 *   Phantom is retried with the same key, a message Phantom marked
 *   failed through the retry route.
 */

import { defineStore } from 'pinia'
import { ref } from 'vue'
import { bridgeApi } from '@/api/resources'
import { realtime } from '@/api/realtime'
import type { BridgeRef, DeltaEvent, Message } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { contiguousSeq, hasGap, mergeMessages, rewindMessages } from '@/utils/agent/messages'
import { createPending, failPending, retryPending, type PendingSend } from '@/utils/agent/outbox'
import { plainMentions } from '@/utils/agent/refs'
import { applyDelta, type StreamBuffer } from '@/utils/agent/stream'
import { useAgentConversationsStore } from './agentConversations'
import { useAgentWorkStore } from './agentWork'
import { useUiStore } from './ui'

const PAGE = 200

export const useAgentMessagesStore = defineStore('agentMessages', () => {
  const byConversation = ref<Record<number, Message[]>>({})
  const streams = ref<Record<number, StreamBuffer>>({})
  const pending = ref<Record<number, PendingSend[]>>({})
  const loading = ref<Record<number, boolean>>({})
  const announcement = ref<string>('')

  const conversations = useAgentConversationsStore()
  const ui = useUiStore()

  const fetching = new Map<number, Promise<void>>()

  function merge(conversationId: number, incoming: Message[]): void {
    byConversation.value[conversationId] = mergeMessages(byConversation.value[conversationId] ?? [], incoming)
  }

  /**
   * Read the messages after the contiguous run held (all of them the
   * first time), page by page. Concurrent calls share one fetch.
   */
  function fetchAfter(conversationId: number): Promise<void> {
    const running = fetching.get(conversationId)

    if (running) {
      return running
    }

    const work = (async () => {
      loading.value[conversationId] = true

      try {
        for (;;) {
          const after = contiguousSeq(byConversation.value[conversationId] ?? [])
          const page = await bridgeApi.messages(conversationId, after, PAGE)

          merge(conversationId, page.items)

          if (page.items.length < PAGE) {
            break
          }
        }
      } finally {
        loading.value[conversationId] = false
        fetching.delete(conversationId)
      }
    })()

    fetching.set(conversationId, work)

    return work
  }

  /**
   * Make sure a conversation's history is held.
   */
  async function ensure(conversationId: number): Promise<void> {
    if (byConversation.value[conversationId]) {
      return
    }

    byConversation.value[conversationId] = []

    await fetchAfter(conversationId).catch(ui.fail)
  }

  async function deliver(item: PendingSend): Promise<void> {
    try {
      const message = await bridgeApi.send(item.conversationId, item.input, item.key)

      merge(item.conversationId, [message])
      pending.value[item.conversationId] = (pending.value[item.conversationId] ?? []).filter((entry) => entry.localId !== item.localId)
      conversations.touch(item.conversationId, message.seq, message.created_at)
    } catch (error) {
      const text = error instanceof Error ? error.message : t('agent.toasts.couldNotSend')

      pending.value[item.conversationId] = (pending.value[item.conversationId] ?? []).map((entry) => (entry.localId === item.localId ? failPending(entry, text) : entry))
    }
  }

  /**
   * Send a message (`shareSensitive`: the user approved sending its
   * sensitive references to a model provider).
   */
  async function send(conversationId: number, content: string, refs: BridgeRef[], shareSensitive = false): Promise<void> {
    const item = createPending(conversationId, content, refs)

    if (shareSensitive) {
      item.input = { ...item.input, share_sensitive: true }
    }

    pending.value[conversationId] = [...(pending.value[conversationId] ?? []), item]

    await deliver(item)
  }

  /**
   * Send again a message that never reached Phantom, with its key.
   */
  async function resend(conversationId: number, localId: string): Promise<void> {
    const item = pending.value[conversationId]?.find((entry) => entry.localId === localId)

    if (!item) {
      return
    }

    const again = retryPending(item)

    pending.value[conversationId] = pending.value[conversationId]!.map((entry) => (entry.localId === localId ? again : entry))

    await deliver(again)
  }

  /**
   * Retry a message Phantom stored and marked failed.
   */
  async function retry(message: Message): Promise<void> {
    try {
      merge(message.conversation_id, [await bridgeApi.retry(message.id)])
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Go back to an edited message: drop what followed it, with its
   * streams, and read the tasks and approvals again (those of the
   * removed work are gone).
   */
  function rewind(edited: Message): void {
    const held = byConversation.value[edited.conversation_id]

    if (!held) {
      return
    }

    for (const message of held) {
      if (message.seq >= edited.seq) {
        delete streams.value[message.id]
      }
    }

    byConversation.value[edited.conversation_id] = rewindMessages(held, edited)
    void useAgentWorkStore().load()
  }

  /**
   * Change a message the user sent and have it answered again;
   * everything after it is removed.
   *
   * Returns:
   *     Whether Phantom accepted the edit.
   */
  async function edit(message: Message, content: string): Promise<boolean> {
    try {
      rewind(await bridgeApi.edit(message.id, content))

      return true
    } catch (error) {
      ui.fail(error)

      return false
    }
  }

  /**
   * Drop a send that could not be stored.
   */
  function discard(conversationId: number, localId: string): void {
    pending.value[conversationId] = (pending.value[conversationId] ?? []).filter((entry) => entry.localId !== localId)
  }

  function onMessage(data: Record<string, unknown>): void {
    const message = data.message as Message | undefined

    if (!message) {
      return
    }

    conversations.touch(message.conversation_id, message.seq, message.created_at)

    if (data.type === 'message.edited') {
      rewind(message)

      return
    }

    if (message.sender.kind === 'user') {
      const waiting = pending.value[message.conversation_id] ?? []
      const twin = waiting.find((entry) => entry.state === 'sending' && entry.input.content === message.content)

      pending.value[message.conversation_id] = waiting.filter((entry) => entry !== twin)
    }

    const held = byConversation.value[message.conversation_id]

    if (!held) {
      return
    }

    const gap = hasGap(held, message.seq)

    merge(message.conversation_id, [message])

    if (data.type === 'message.completed' || !message.streaming) {
      delete streams.value[message.id]
    }

    if (data.type === 'message.completed' && message.sender.kind !== 'user' && message.type === 'text' && message.conversation_id === conversations.activeId) {
      announcement.value = t('agent.toasts.replyComplete', { text: plainMentions(message.content).slice(0, 80) })
    }

    if (gap) {
      void fetchAfter(message.conversation_id).catch(() => undefined)
    }
  }

  function onDelta(data: DeltaEvent): void {
    streams.value[data.message_id] = applyDelta(streams.value[data.message_id], data.offset, data.text)

    const held = byConversation.value[data.conversation_id]

    if (held && !held.some((message) => message.id === data.message_id)) {
      void fetchAfter(data.conversation_id).catch(() => undefined)
    }
  }

  realtime.on('bridge.message', (message) => onMessage(message.data ?? {}))
  realtime.on('bridge.delta', (message) => message.data && onDelta(message.data as DeltaEvent))

  realtime.on('reconnected', () => {
    for (const id of Object.keys(byConversation.value)) {
      void fetchAfter(Number(id)).catch(() => undefined)
    }
  })

  return { byConversation, streams, pending, loading, announcement, ensure, fetchAfter, send, resend, retry, edit, discard, onMessage, onDelta }
})
