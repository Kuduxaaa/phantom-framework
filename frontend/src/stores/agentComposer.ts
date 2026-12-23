/**
 * Composer drafts, one per conversation (and one for the new
 * conversation), so a draft follows its conversation between the Agent
 * page and the panel and survives navigation. "Attach to conversation"
 * from any module adds a reference chip (or a quoted selection) to the
 * draft of the open conversation and asks the composer for focus.
 * `focusSeen` is the last request a composer answered, so one that opens
 * because of the request takes the focus too.
 * Drafts are kept for the tab's life (sessionStorage), so a reload keeps
 * them too.
 */

import { defineStore } from 'pinia'
import { useSessionStorage } from '@vueuse/core'
import { computed, ref } from 'vue'
import type { BridgeRef } from '@/api/bridgeTypes'
import { dedupeRefs, refKey, type AttachedRef } from '@/utils/agent/refs'
import { useAgentConversationsStore } from './agentConversations'

export interface Draft {
  text: string
  refs: AttachedRef[]
}

const QUOTE_LIMIT = 4_000

export const useAgentComposerStore = defineStore('agentComposer', () => {
  const drafts = useSessionStorage<Record<string, Draft>>('phantom.agent.drafts', {})
  const focusTick = ref<number>(0)
  const focusSeen = ref<number>(0)

  const conversations = useAgentConversationsStore()

  const key = computed<string>(() => (conversations.activeId === null ? 'new' : String(conversations.activeId)))
  const draft = computed<Draft>(() => drafts.value[key.value] ?? { text: '', refs: [] })

  function write(next: Draft, at: string = key.value): void {
    drafts.value = { ...drafts.value, [at]: next }
  }

  /**
   * Change the open draft's text.
   */
  function setText(text: string): void {
    write({ ...draft.value, text })
  }

  /**
   * Attach references to a draft, the open one by default.
   */
  function attach(refs: AttachedRef[], at: string = key.value): void {
    const target = drafts.value[at] ?? { text: '', refs: [] }

    write({ ...target, refs: dedupeRefs([...target.refs, ...refs]) }, at)
    focusTick.value += 1
  }

  /**
   * Quote selected text into the open draft, with its source attached.
   */
  function quote(text: string, source: AttachedRef | null): void {
    const lines = text.slice(0, QUOTE_LIMIT).trim().split('\n').map((line) => `> ${line}`).join('\n')
    const before = draft.value.text.trim()

    write({ text: before ? `${before}\n\n${lines}\n\n` : `${lines}\n\n`, refs: source ? dedupeRefs([...draft.value.refs, source]) : draft.value.refs })
    focusTick.value += 1
  }

  /**
   * Remove one chip.
   */
  function detach(ref: BridgeRef): void {
    write({ ...draft.value, refs: draft.value.refs.filter((item) => refKey(item) !== refKey(ref)) })
  }

  /**
   * Empty a draft after it was sent.
   */
  function clear(at: string = key.value): void {
    const { [at]: _gone, ...rest } = drafts.value

    drafts.value = rest
  }

  /**
   * Move the new conversation's draft to the conversation it created.
   */
  function adopt(conversationId: number): void {
    const fresh = drafts.value.new

    if (fresh) {
      clear('new')
      write(fresh, String(conversationId))
    }
  }

  return { drafts, draft, key, focusTick, focusSeen, setText, attach, quote, detach, clear, adopt }
})
