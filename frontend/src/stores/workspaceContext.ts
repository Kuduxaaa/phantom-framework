/**
 * The workspace context of this window (`docs/design/workspace-context.md`):
 * what the user is looking at, assembled from the parts the open modules
 * contribute (History's filters and selection, the open note, the
 * selected finding, ...) on top of the page itself. The publisher sends
 * it over the WebSocket; the agent panel reads it for its "Sees" line.
 *
 * Selected text comes only from an explicit action on a selection the
 * user made (the selection menu), exactly as shown on screen, and is
 * forgotten when the page changes.
 */

import { defineStore } from 'pinia'
import { computed, markRaw, ref, shallowRef } from 'vue'
import type { SelectedText, WorkspaceContext } from '@/api/bridgeTypes'
import { mergeParts, type ContextBase, type ContextPart } from '@/utils/agent/context'
import type { PublisherStatus } from '@/utils/agent/contextPublisher'

export type PartGetter = () => ContextPart | null | undefined

export const useWorkspaceContextStore = defineStore('workspaceContext', () => {
  const base = ref<ContextBase>({ module: 'workspace', page: 'workspace' })
  const parts = shallowRef<Map<string, PartGetter>>(new Map())
  const selectedText = ref<SelectedText | null>(null)
  const status = ref<PublisherStatus>('idle')
  const error = ref<string | null>(null)
  const windowId = ref<string>('')

  const context = computed<WorkspaceContext>(() => {
    const contributed = [...parts.value.values()].map((getter) => getter()).filter((part): part is ContextPart => Boolean(part))
    const text = selectedText.value ? [{ selection: { text: selectedText.value } }] : []

    return mergeParts(base.value, [...contributed, ...text])
  })

  /**
   * Add (or replace) a module's part.
   */
  function register(id: string, getter: PartGetter): void {
    parts.value = new Map(parts.value).set(id, markRaw(getter))
  }

  /**
   * Remove a module's part when it leaves the screen.
   */
  function unregister(id: string, getter?: PartGetter): void {
    if (!parts.value.has(id) || (getter && parts.value.get(id) !== getter)) {
      return
    }

    const next = new Map(parts.value)

    next.delete(id)
    parts.value = next
  }

  /**
   * Share a text selection the user chose to hand to the agent.
   */
  function shareText(text: SelectedText | null): void {
    selectedText.value = text
  }

  return { base, parts, selectedText, status, error, windowId, context, register, unregister, shareText }
})
