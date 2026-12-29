<script setup lang="ts">
/**
 * Right-click actions of one row in the HTTP history table: send to the
 * repeater, Intruder, replay, compare, create a finding or link the request (or the selection) to one, scan the host, bookmark, tag or annotate
 * (for every selected row when several are selected), copy as URL or
 * cURL, export as HAR (the row, or the selection), change or filter by
 * the host's scope, explain one request with the agent or attach rows to the conversation, and delete (the row, or the selection; confirmed in
 * place). Must sit inside the table's `ContextMenu`.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PFlowAnnotateMenu from './PFlowAnnotateMenu.vue'
import {
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuShortcut,
} from '@/components/ui/context-menu'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { useFlowActions } from '@/composables/useFlowActions'
import { useHarExport } from '@/composables/useHarExport'
import { useFindingFromFlow } from '@/composables/useFindingFromFlow'
import { useFlowDeleteStore } from '@/stores/flowDelete'
import { useIntruderStore } from '@/stores/intruder'
import { useAccessStore } from '@/stores/access'
import { useUiStore } from '@/stores/ui'
import type { ProxyEntry } from '@/types'
import { explainDraft } from '@/utils/agent/researchTasks'

interface Props {
  row:     ProxyEntry
  targets: ProxyEntry[]
}

const props = defineProps<Props>()

const emit = defineEmits<{
  repeat:     [entry: ProxyEntry, send: boolean]
  filterHost: [host: string]
  compare:    [entry: ProxyEntry]
  note:       [entry: ProxyEntry]
  tags:       []
}>()

const actions = useFlowActions()
const agent = useAttachToAgent()

/**
 * Attach the row (or the selected rows) to the open conversation.
 */
function explain(): void {
  agent.start(explainDraft({ id: props.row.id, label: `${props.row.method} ${props.row.host}${props.row.path}`.slice(0, 120) }))
}

function attach(): void {
  agent.attach(props.targets.map((entry) => ({ kind: 'flow', id: entry.id, label: `${entry.method} ${entry.host}${entry.path}`.slice(0, 120) })))
}

const ui = useUiStore()

const createFinding = useFindingFromFlow()

const intruder = useIntruderStore()
const access = useAccessStore()
const flowDelete = useFlowDeleteStore()
const har = useHarExport(() => ({ query: {}, ids: props.targets.map((entry) => entry.id) }))

void har.loadPolicy()

let handoff = false

/**
 * Open another surface (tag picker, note) from the menu. The menu then
 * leaves focus alone when it closes, so the surface keeps its input
 * focused instead of the history row taking it back.
 */
function handOff(open: () => void): void {
  handoff = true
  open()
}

function settleFocus(event: Event): void {
  if (handoff) {
    event.preventDefault()
  }

  handoff = false
}
</script>

<template>
  <ContextMenuContent class="w-64" @close-auto-focus="settleFocus">
    <ContextMenuLabel class="p-flows__menu-label">{{ row.method }} {{ row.host }}</ContextMenuLabel>

    <ContextMenuItem @select="emit('repeat', row, false)">
      <PIcon name="arrow-right" :size="14" />
      Send to Repeater
      <ContextMenuShortcut>R</ContextMenuShortcut>
    </ContextMenuItem>

    <ContextMenuItem @select="emit('repeat', row, true)">
      <PIcon name="refresh" :size="14" />
      Replay now
      <ContextMenuShortcut>⇧R</ContextMenuShortcut>
    </ContextMenuItem>

    <ContextMenuItem :disabled="row.kind === 'websocket'" @select="intruder.fromFlow(row.id)">
      <PIcon name="crosshair" :size="14" />
      Send to Intruder
    </ContextMenuItem>

    <ContextMenuItem :disabled="row.kind === 'websocket'" @select="access.fromSelection(targets.map((entry) => entry.id))">
      <PIcon name="shield" :size="14" />
      {{ targets.length > 1 ? `Access check ${targets.length} requests` : 'Access check' }}
    </ContextMenuItem>

    <ContextMenuItem @select="emit('compare', row)">
      <PIcon name="layers" :size="14" />
      Compare
    </ContextMenuItem>

    <ContextMenuItem v-if="targets.length === 1" @select="explain">
      <PIcon name="agent" :size="14" />
      Explain with agent
    </ContextMenuItem>

    <ContextMenuItem @select="attach">
      <PIcon name="agent" :size="14" />
      {{ targets.length > 1 ? `Attach ${targets.length} to conversation` : 'Attach to conversation' }}
    </ContextMenuItem>

    <ContextMenuItem @select="handOff(() => createFinding(row))">
      <PIcon name="bug" :size="14" />
      Create finding from this request…
    </ContextMenuItem>

    <ContextMenuItem @select="handOff(() => ui.open('linkFinding', { flowIds: targets.map((entry) => entry.id), label: targets.length === 1 ? `${row.method} ${row.host}${row.path}`.slice(0, 160) : `${targets.length} selected requests` }))">
      <PIcon name="finding" :size="14" />
      Link to finding…
    </ContextMenuItem>

    <ContextMenuItem @select="actions.scanHost(row)">
      <PIcon name="scan" :size="14" />
      Scan {{ row.host }}…
    </ContextMenuItem>

    <ContextMenuSeparator class="bg-hair" />

    <PFlowAnnotateMenu :targets="targets" @note="(entry: ProxyEntry) => handOff(() => emit('note', entry))" @tags="handOff(() => emit('tags'))" />

    <ContextMenuSeparator class="bg-hair" />

    <ContextMenuItem @select="actions.copyUrl(row)">
      <PIcon name="copy" :size="14" />
      Copy URL
    </ContextMenuItem>

    <ContextMenuItem @select="actions.copyCurl(row)">
      <PIcon name="command" :size="14" />
      Copy as cURL
    </ContextMenuItem>

    <ContextMenuItem class="p-flows__risky" @select="actions.copyCurl(row, true)">
      <PIcon name="eye" :size="14" />
      Copy as cURL with secrets
    </ContextMenuItem>

    <ContextMenuItem @select="har.review(false, targets.length === 1 ? 'this request' : `${targets.length} selected requests`)">
      <PIcon name="download" :size="14" />
      Export {{ targets.length > 1 ? `${targets.length} requests` : '' }} as HAR
    </ContextMenuItem>

    <ContextMenuItem v-if="har.canReveal.value" class="p-flows__risky" @select="har.review(true, targets.length === 1 ? 'this request' : `${targets.length} selected requests`)">
      <PIcon name="eye" :size="14" />
      Export as HAR with secrets
    </ContextMenuItem>

    <ContextMenuSeparator class="bg-hair" />

    <ContextMenuItem v-if="!row.in_scope" @select="actions.addToScope(row.host)">
      <PIcon name="target" :size="14" />
      Add host to scope
    </ContextMenuItem>

    <ContextMenuItem v-else @select="actions.removeFromScope(row.host)">
      <PIcon name="target" :size="14" />
      Remove host from scope
    </ContextMenuItem>

    <ContextMenuItem @select="actions.excludeHost(row.host)">
      <PIcon name="close" :size="14" />
      Exclude host from scope
    </ContextMenuItem>

    <ContextMenuItem @select="emit('filterHost', row.host)">
      <PIcon name="filter" :size="14" />
      Show only this host
    </ContextMenuItem>

    <ContextMenuSeparator class="bg-hair" />

    <ContextMenuItem class="p-flows__danger" @select="flowDelete.ask(targets.map((entry) => entry.id))">
      <PIcon name="trash" :size="14" />
      {{ targets.length > 1 ? `Delete ${targets.length} selected` : 'Delete' }}
      <ContextMenuShortcut>Del</ContextMenuShortcut>
    </ContextMenuItem>
  </ContextMenuContent>
</template>

<style scoped>
.p-flows__risky {
  color: var(--warn);
}

.p-flows__danger {
  color: var(--err);
}

.p-flows__menu-label {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-faint);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
</style>
