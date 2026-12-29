<script setup lang="ts">
/**
 * Summary on top of the exchange detail: method and URL, status, timing
 * and size, the bookmark, and the two actions that reuse a request most
 * (Repeater, Intruder), beside "Ask agent" (`PAskAgent`). The rest is
 * in the ⋯ menu: send again, Intruder beside the table, copy as cURL
 * with secrets redacted, tags,
 * a note on the request, a new linked note, its cookies, and delete,
 * confirmed in place like every delete in the history. `inline` is the
 * wide row below the table, with room for status, time and size, which
 * the table beside a narrow panel already shows.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PButton from '@/components/atoms/PButton.vue'
import PAskAgent from '@/components/agent/PAskAgent.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator, DropdownMenuShortcut } from '@/components/ui/dropdown-menu'
import { useAnnotationsStore } from '@/stores/annotations'
import { useFlowDeleteStore } from '@/stores/flowDelete'
import { useIntruderStore } from '@/stores/intruder'
import { useUiStore } from '@/stores/ui'
import { formatBytes } from '@/utils/format'
import { curlCommand } from '@/utils/httpMessage'
import type { FlowDetail } from '@/api/types'
import type { ProxyEntry } from '@/types'
import { maskText, maskUrl } from '@/utils/secrets'

interface Props {
  request:     ProxyEntry
  flow:        FlowDetail | null
  cookies?:    number
  inline?:     boolean
  splittable?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  cookies:    0,
  inline:     false,
  splittable: false,
})

const split = defineModel<boolean>('split', { default: false })

const emit = defineEmits<{
  repeat:  [send: boolean]
  cookies: []
  tags:    []
  note:    []
  newNote: []
}>()

const ui = useUiStore()
const intruder = useIntruderStore()
const flowDelete = useFlowDeleteStore()
const annotations = useAnnotationsStore()

function toggleStar(): void {
  annotations.bookmark([props.request.id], !props.request.bookmarked).catch(ui.fail)
}

/**
 * Run once the menu has closed and given the focus back, so what opens
 * keeps it.
 */
function later(action: () => void): void {
  window.setTimeout(action, 60)
}

const statusClass = computed<string>(() => `tok-status-${String(props.request.status)[0] ?? '0'}`)

/**
 * What is unusual about the request: how it was made, held or failed.
 */
const flags = computed<string[]>(() => {
  const { error, source, intercepted, edited } = props.request
  const made = source === 'replay' ? 'Replay' : source === 'intruder' ? 'Intruder' : source === 'scan' ? 'Scan' : ''

  return [error ? 'Failed' : '', made, intercepted ? (edited ? 'Edited in Intercept' : 'Intercepted') : ''].filter(Boolean)
})

/**
 * Copy the exchange as a cURL command with its secrets masked.
 */
async function copyCurl(): Promise<void> {
  if (!props.flow) {
    return
  }

  const { command, binary } = curlCommand(props.flow)
  const text = maskText(command)
  const notes = [binary && 'binary body left out', text !== command && 'secrets redacted; right-click the request to copy them'].filter(Boolean)

  try {
    await navigator.clipboard.writeText(text)
    ui.notify(notes.length ? `Copied cURL command (${notes.join(', ')})` : 'Copied cURL command')
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <header class="p-detail__head">
    <div class="p-detail__url" :title="maskUrl(`${request.scheme}://${request.host}${request.path}`)">
      <span class="tok-method" :class="`tok-method-${request.method.toLowerCase()}`">{{ request.method }}</span>
      <span class="p-detail__host">{{ [80, 443].includes(request.port) ? request.host : `${request.host}:${request.port}` }}</span><span class="p-detail__path">{{ maskUrl(request.path) }}</span>
    </div>

    <div v-if="inline || flags.length" class="p-detail__meta">
      <template v-if="inline">
        <span v-if="request.status && !request.error" class="p-detail__badge tok-status" :class="statusClass">{{ request.status }}</span>
        <span>{{ request.dur }} ms</span>
        <span>{{ formatBytes(request.size) }}</span>
      </template>
      <span v-for="flag in flags" :key="flag" class="p-detail__badge" :class="{ 'is-err': flag === 'Failed' }">{{ flag }}</span>
    </div>

    <div class="p-detail__actions">
      <button type="button" class="p-detail__star" :class="{ 'is-on': request.bookmarked }" :aria-pressed="request.bookmarked" :title="request.bookmarked ? 'Remove bookmark (B)' : 'Bookmark (B)'" :aria-label="request.bookmarked ? 'Remove bookmark' : 'Bookmark'" @click="toggleStar">
        <PIcon name="star" :size="14" />
      </button>
      <PButton v-if="inline" size="sm" variant="ghost" :disabled="!flow || flow.kind === 'websocket'" @click="flow && intruder.fromFlow(flow.id)">Intruder</PButton>
      <PAskAgent kind="flow" :id="request.id" :label="`${request.method} ${request.host}${request.path}`" variant="ghost" />
      <PButton size="sm" variant="secondary" :disabled="!flow" @click="emit('repeat', false)">Repeater</PButton>
      <PMoreMenu label="Request actions">
        <DropdownMenuItem v-if="!inline" :disabled="!flow || flow.kind === 'websocket'" @select="flow && intruder.fromFlow(flow.id)"><PIcon name="crosshair" :size="14" />Send to Intruder</DropdownMenuItem>
        <DropdownMenuItem :disabled="!flow" @select="emit('repeat', true)"><PIcon name="refresh" :size="14" />Send again</DropdownMenuItem>
        <DropdownMenuItem :disabled="!flow" @select="copyCurl"><PIcon name="copy" :size="14" />Copy as cURL</DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem v-if="splittable" @select="split = !split"><PIcon name="panel-bottom" :size="14" />{{ split ? 'Show one at a time' : 'Show request and response together' }}</DropdownMenuItem>
        <DropdownMenuItem v-if="cookies" @select="emit('cookies')"><PIcon name="layers" :size="14" />Cookies<DropdownMenuShortcut>{{ cookies }}</DropdownMenuShortcut></DropdownMenuItem>
        <DropdownMenuItem @select="later(() => emit('tags'))"><PIcon name="tag" :size="14" />Tags…</DropdownMenuItem>
        <DropdownMenuItem :disabled="!flow" @select="later(() => emit('note'))"><PIcon name="edit" :size="14" />Comment…</DropdownMenuItem>
        <DropdownMenuItem @select="emit('newNote')"><PIcon name="note" :size="14" />New note about this</DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" @select="flowDelete.ask([request.id])"><PIcon name="trash" :size="14" />Delete…</DropdownMenuItem>
      </PMoreMenu>
    </div>
  </header>
</template>

<style scoped>
.p-detail__head {
  container: detail-head / inline-size;
  display: flex;
  align-items: center;
  gap: 8px 14px;
  height: 48px;
  flex-shrink: 0;
  padding: 0 46px 0 18px;
}

.p-detail__url {
  flex: 1 1 0;
  min-width: 0;
  padding-right: 0;
}

.p-detail__head.is-inline .p-detail__meta,
.p-detail__head.is-inline .p-detail__actions {
  flex-shrink: 0;
  flex-shrink: 0;
}

.p-detail__url {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: baseline;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
  white-space: nowrap;
  overflow: hidden;
}

.p-detail__host {
  flex-shrink: 0;
  max-width: 45%;
  overflow: hidden;
  text-overflow: ellipsis;
  color: var(--fg-subtle);
}

.p-detail__path {
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-detail__meta {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
  font-variant-numeric: tabular-nums;
}

.p-detail__badge {
  display: inline-flex;
  align-items: center;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-detail__badge.is-held {
  font-family: var(--font-sans);
  color: var(--fg);
}

.p-detail__badge.is-err {
  color: var(--err);
}

.p-detail__actions {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 4px;
}

.p-detail__star {
  width: 28px;
  height: 28px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-detail__star:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-detail__star.is-on {
  color: var(--star);
}

.p-detail__star.is-on :deep(path) {
  fill: currentColor;
}
</style>
