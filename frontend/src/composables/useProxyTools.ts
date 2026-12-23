/**
 * The tools of the proxy page and the counts shown beside them in the
 * sidebar: held requests, repeater tabs, running attacks and comparer
 * slots. History carries no count; the traffic scopes below it show the
 * real totals, where the loaded page size would only mislead.
 */

import { computed } from 'vue'
import type { IconName } from '@/components/icons/icon-paths'
import { useComparerStore } from '@/stores/comparer'
import { useInterceptStore } from '@/stores/intercept'
import { useIntruderStore } from '@/stores/intruder'
import { useAccessStore } from '@/stores/access'
import type { HistoryScope } from '@/utils/historyQuery'

export type ProxyTool = 'history' | 'intercept' | 'repeater' | 'intruder' | 'access' | 'comparer' | 'decoder' | 'sequencer' | 'oob' | 'collections' | 'timeline' | 'settings'

export type ProxyScope = HistoryScope

export interface ToolItem {
  id:      ProxyTool
  label:   string
  icon:    IconName
  count?:  number
  urgent?: boolean
}

/**
 * Tool list for the sidebar. `repeaterCount` reads the number of open
 * repeater tabs, which only the mounted repeater knows.
 */
export function useProxyTools(repeaterCount: () => number) {
  const intercept = useInterceptStore()
  const comparer = useComparerStore()
  const intruder = useIntruderStore()
  const access = useAccessStore()

  const tools = computed<ToolItem[]>(() => [
    { id: 'history',   label: 'History',   icon: 'list' },
    { id: 'intercept', label: 'Intercept', icon: 'pause',    count: intercept.held.length, urgent: intercept.held.length > 0 },
    { id: 'repeater',  label: 'Repeater',  icon: 'refresh',  count: repeaterCount() },
    { id: 'intruder',  label: 'Intruder',  icon: 'crosshair', count: intruder.running },
    { id: 'access',    label: 'Access check', icon: 'shield', count: access.running },
    { id: 'comparer',  label: 'Comparer',  icon: 'layers',   count: Number(Boolean(comparer.left)) + Number(Boolean(comparer.right)) },
    { id: 'decoder',   label: 'Decoder',   icon: 'decoder' },
    { id: 'sequencer', label: 'Sequencer', icon: 'graph' },
    { id: 'oob',       label: 'Callbacks', icon: 'external' },
    { id: 'collections', label: 'Collections', icon: 'folder' },
    { id: 'timeline',  label: 'Timeline',  icon: 'clock' },
    { id: 'settings',  label: 'Settings',  icon: 'settings' },
  ])

  return { tools }
}
