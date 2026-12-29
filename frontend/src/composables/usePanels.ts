/**
 * Shared panels whose state several components read and change: the
 * sidebar is resized from its own edge and toggled from its head and
 * the Ctrl+B shortcut, and the agent panel from its edge, the sidebar,
 * Ctrl+. and every "Attach to conversation" action, so all of them must
 * use the same instance.
 */

import { useResizable, type Resizable } from './useResizable'

let sidebar: Resizable | null = null

let agent: Resizable | null = null

/**
 * The sidebar, holding the modules, the current page's own list and the
 * conversations.
 */
export function useSidebarPanel(): Resizable {
  sidebar ??= useResizable('sidebar', { initial: 260, min: 220, max: 420, collapsible: true })

  return sidebar
}

/**
 * The agent panel on the right of every page; closed until opened.
 */
export function useAgentPanel(): Resizable {
  agent ??= useResizable('agent', { initial: 400, min: 340, max: 640, collapsible: true, collapsed: true })

  return agent
}
