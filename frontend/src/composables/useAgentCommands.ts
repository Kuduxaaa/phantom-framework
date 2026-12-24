/**
 * The agent's entries in the command palette: open the Agent page,
 * toggle the panel, start a conversation, summarise the workspace's research
 * (a review-first request in the composer), attach what is open on screen,
 * and pause or resume sharing this view with the open conversation.
 */

import { computed, type ComputedRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { useAgentPanel } from '@/composables/usePanels'
import type { Command } from '@/composables/usePaletteCommands'
import { t, tn } from '@/i18n'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useWorkspaceStore } from '@/stores/workspace'
import { useWorkspaceContextStore } from '@/stores/workspaceContext'
import { summariseDraft } from '@/utils/agent/researchTasks'

export function useAgentCommands(): ComputedRef<Command[]> {
  const router = useRouter()
  const route = useRoute()
  const panel = useAgentPanel()
  const conversations = useAgentConversationsStore()
  const composer = useAgentComposerStore()
  const context = useWorkspaceContextStore()
  const agent = useAttachToAgent()
  const workspace = useWorkspaceStore()

  const panelKey = /mac/i.test(navigator.platform) ? '⌘ .' : 'Ctrl .'

  function reveal(): void {
    if (route.path !== '/agent' && panel.collapsed.value) {
      panel.toggle()
    }
  }

  return computed<Command[]>(() => {
    const list: Command[] = [
      { id: 'go-agent', group: 'Navigate', label: t('agent.commands.goAgent'), kbd: 'G A', icon: 'agent', run: () => void router.push('/agent') },
      {
        id:    'agent-panel',
        group: 'Actions',
        label: panel.collapsed.value ? t('agent.commands.showPanel') : t('agent.commands.hidePanel'),
        kbd:   panelKey,
        icon:  'inspector',
        run:   () => panel.toggle(),
      },
      {
        id:    'agent-new',
        group: 'Actions',
        label: t('agent.commands.newConversation'),
        sub:   t('agent.commands.newSub'),
        icon:  'agent',
        run:   () => {
          conversations.startNew()
          reveal()
          composer.focusTick += 1
        },
      },
    ]

    if (workspace.current) {
      const name = workspace.current.name

      list.push({
        id:    'agent-summarise',
        group: 'Actions',
        label: t('agent.commands.summarise'),
        sub:   t('agent.commands.summariseSub'),
        icon:  'agent',
        run:   () => agent.start(summariseDraft(name)),
      })
    }

    const open = context.context.open ?? []
    const selected = context.context.selection?.refs ?? []

    if (open.length || selected.length) {
      list.push({
        id:    'agent-attach',
        group: 'Actions',
        label: selected.length ? tn('agent.commands.attachSelected', selected.length) : t('agent.commands.attachOpen'),
        icon:  'agent',
        run:   () => agent.attach(selected.length ? selected : open),
      })
    }

    if (conversations.active) {
      const active = conversations.active

      list.push({
        id:    'agent-share',
        group: 'Actions',
        label: active.share_context ? t('agent.commands.pauseShare') : t('agent.commands.share'),
        sub:   active.title,
        icon:  active.share_context ? 'lock' : 'eye',
        run:   () => conversations.update(active.id, { share_context: !active.share_context }),
      })
    }

    return list
  })
}
