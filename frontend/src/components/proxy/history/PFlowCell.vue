<script setup lang="ts">
/**
 * One cell of the HTTP history table: the value of `column` for `entry`,
 * formatted for that column (bookmark star, tag chips, method chip, lock
 * on HTTPS hosts, masked path, coloured status, sizes and times aligned
 * as numbers). A WebSocket session shows a WS chip with its message and
 * byte counts, its message count as the type and its stored bytes as
 * the size. The star toggles the bookmark without selecting the row.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagChip from '@/components/annotations/PTagChip.vue'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import type { ProxyEntry } from '@/types'
import { clock, hostLabel, shortMime } from '@/utils/flowColumns'
import { formatBytes } from '@/utils/format'
import { maskUrl } from '@/utils/secrets'
import { tagPath } from '@/utils/tagPage'
import { sessionTooltip } from '@/utils/websocket'

interface Props {
  column: string
  entry:  ProxyEntry
}

const props = defineProps<Props>()

const annotations = useAnnotationsStore()
const ui = useUiStore()
const router = useRouter()

const tags = computed(() =>
  props.column === 'tags' ? props.entry.tag_ids.map((id) => annotations.tagById.get(id)).filter((tag) => tag !== undefined) : [],
)

/**
 * The path and what is asked of it, told apart by weight.
 */
const address = computed<[string, string]>(() => {
  const path = props.column === 'path' ? maskUrl(props.entry.path) : ''
  const at = path.indexOf('?')

  return at < 0 ? [path, ''] : [path.slice(0, at), path.slice(at)]
})

function toggleStar(): void {
  annotations.bookmark([props.entry.id], !props.entry.bookmarked).catch(ui.fail)
}

function statusClass(entry: ProxyEntry): string {
  if (entry.error) {
    return 'tok-status-5'
  }

  return entry.status ? `tok-status tok-status-${String(entry.status)[0]}` : 'p-flows__faint'
}
</script>

<template>
  <span v-if="column === 'star'" role="gridcell" class="p-flows__td p-flows__star-cell">
    <button
      type="button"
      class="p-flows__star"
      :class="{ 'is-on': entry.bookmarked }"
      :aria-pressed="entry.bookmarked"
      :aria-label="entry.bookmarked ? 'Remove bookmark' : 'Bookmark'"
      @click.stop="toggleStar"
      @dblclick.stop
    >
      <PIcon name="star" :size="13" />
    </button>
  </span>
  <span v-else-if="column === 'tags'" role="gridcell" class="p-flows__td p-flows__tags">
    <PTagChip
      v-for="tag in tags.slice(0, 3)"
      :key="tag!.id"
      :name="tag!.name"
      :color="tag!.color"
      compact
      class="p-flows__tag"
      :title="`${tag!.name} · everything with this tag`"
      @click.stop="router.push(tagPath(tag!.id))"
      @dblclick.stop
    />
    <span v-if="tags.length > 3" class="p-flows__more">+{{ tags.length - 3 }}</span>
  </span>
  <span v-else-if="column === 'id'" role="gridcell" class="p-flows__td p-flows__mono p-flows__faint">{{ entry.id }}</span>
  <span v-else-if="column === 'method'" role="gridcell" class="p-flows__td">
    <span v-if="entry.kind === 'websocket'" class="p-flows__method p-flows__ws" :title="sessionTooltip(entry.ws)">WS</span>
    <span v-else class="p-flows__method" :class="`tok-method-${entry.method.toLowerCase()}`">{{ entry.method }}</span>
  </span>
  <span v-else-if="column === 'host'" role="gridcell" class="p-flows__td p-flows__host" :title="hostLabel(entry)">
    <PIcon v-if="entry.is_https" name="lock" :size="10" class="p-flows__lock" />
    <span class="p-flows__host-name">{{ hostLabel(entry) }}</span>
  </span>
  <span v-else-if="column === 'path'" role="gridcell" class="p-flows__td p-flows__mono" :title="address.join('')">{{ address[0] }}<span v-if="address[1]" class="p-flows__query">{{ address[1] }}</span></span>
  <span v-else-if="column === 'status'" role="gridcell" class="p-flows__td p-flows__mono" :class="statusClass(entry)">
    {{ entry.error ? 'ERR' : entry.status || '—' }}
  </span>
  <span v-else-if="column === 'mime'" role="gridcell" class="p-flows__td p-flows__faint">
    {{ entry.kind === 'websocket' ? `${((entry.ws?.client_frames ?? 0) + (entry.ws?.server_frames ?? 0)).toLocaleString()} msgs` : shortMime(entry.mime) }}
  </span>
  <span v-else-if="column === 'size'" role="gridcell" class="p-flows__td p-flows__num">{{ formatBytes(entry.kind === 'websocket' ? entry.ws?.stored_bytes ?? 0 : entry.size) }}</span>
  <span v-else-if="column === 'duration'" role="gridcell" class="p-flows__td p-flows__num">{{ entry.dur }} ms</span>
  <span
    v-else-if="column === 'source'"
    role="gridcell" class="p-flows__td p-flows__faint"
    :title="entry.import_batch ? `Imported from HAR · batch ${entry.import_batch.slice(0, 8)}` : entry.label ? `Captured as ${entry.label}` : undefined"
  >{{ entry.source }}<template v-if="entry.label"> · {{ entry.label }}</template></span>
  <span v-else role="gridcell" class="p-flows__td p-flows__num p-flows__faint">{{ clock(entry.ts) }}</span>
</template>

<style scoped>
.p-flows__tag {
  cursor: pointer;
}

.p-flows__star-cell {
  justify-content: center;
  padding: 0;
}

.p-flows__star {
  display: inline-flex;
  padding: 4px;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease-out);
}

:global(.p-flows__row:hover) .p-flows__star,
:global(.p-flows__row.is-selected) .p-flows__star,
.p-flows__star:focus-visible {
  opacity: 1;
}

.p-flows__star:hover {
  color: var(--fg);
}

.p-flows__star.is-on {
  opacity: 1;
  color: var(--star);
}

.p-flows__star.is-on :deep(path) {
  fill: currentColor;
}

.p-flows__tags {
  gap: 4px;
}

.p-flows__more {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-flows__td {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  padding: 0 8px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-flows__mono {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  display: block;
  line-height: 32px;
}

.p-flows__query {
  color: var(--fg-subtle);
}

.p-flows__num {
  justify-content: flex-end;
  font-variant-numeric: tabular-nums;
  color: var(--fg-muted);
}

.p-flows__faint {
  color: var(--fg-faint);
}

.p-flows__host {
  color: var(--fg-muted);
}

.p-flows__host-name {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-flows__lock {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-flows__method {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-flows__method.tok-method-post,
.p-flows__method.tok-method-put,
.p-flows__method.tok-method-patch {
  color: var(--m-post);
}

.p-flows__method.tok-method-delete {
  color: var(--m-delete);
}

.p-flows__method.p-flows__ws {
  color: var(--note);
}

.p-flows__mono.tok-status-2,
.p-flows__mono.tok-status-3 {
  font-weight: 400;
  color: var(--fg-subtle);
}
</style>
