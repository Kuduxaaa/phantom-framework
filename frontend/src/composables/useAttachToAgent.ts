/**
 * "Attach to conversation", the shared contextual action of the History
 * row menu, the request panel, the selection menu, the note row menu,
 * the finding inspector and Report Studio: it adds reference chips (or a
 * quoted selection) to the composer of the open conversation and opens
 * the agent panel when the Agent page is not on screen. `start` puts a
 * ready research task (triage, explain, draft, summarise:
 * `utils/agent/researchTasks.ts`) into the composer for the user to
 * review and send; nothing is sent by itself.
 */

import { useRoute } from 'vue-router'
import type { BridgeRef } from '@/api/bridgeTypes'
import { useAgentPanel } from '@/composables/usePanels'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useWorkspaceContextStore } from '@/stores/workspaceContext'
import type { AttachedRef } from '@/utils/agent/refs'
import type { TaskDraft } from '@/utils/agent/researchTasks'

export function useAttachToAgent() {
  const composer = useAgentComposerStore()
  const context = useWorkspaceContextStore()
  const panel = useAgentPanel()
  const route = useRoute()

  function reveal(): void {
    if (route.path !== '/agent' && panel.collapsed.value) {
      panel.toggle()
    }
  }

  /**
   * Attach research objects.
   */
  function attach(refs: AttachedRef[]): void {
    if (!refs.length) {
      return
    }

    composer.attach(refs)
    reveal()
  }

  /**
   * Quote a text selection, shared with the agent as the selected text
   * of the workspace context (exactly as shown, masked secrets stay
   * masked).
   */
  function attachText(text: string, source: (BridgeRef & { label?: string }) | null): void {
    const trimmed = text.trim()

    if (!trimmed) {
      return
    }

    composer.quote(trimmed, source)

    if (source) {
      context.shareText({ text: trimmed.slice(0, 4_000), source: { kind: source.kind, id: source.id } })
    }

    reveal()
  }

  /**
   * Put a research task into the composer: its references and its
   * instruction after any text already written, once however often it is
   * asked for.
   */
  function start(task: TaskDraft): void {
    const before = composer.draft.text.trim()

    composer.attach(task.refs)

    if (!before.includes(task.text)) {
      composer.setText(before ? `${before}

${task.text}` : task.text)
    }

    composer.focusTick += 1
    reveal()
  }

  return { attach, attachText, start }
}
