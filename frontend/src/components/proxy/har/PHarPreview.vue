<script setup lang="ts">
/**
 * Dry-run result of a HAR import: what the file holds, what would be
 * skipped and why, which hosts it touches and whether they are in scope,
 * and the first entries. A redacted Phantom export is called out, since
 * its masked values are placeholders, not credentials.
 */

import { computed } from 'vue'
import type { HarImportResult } from '@/api/harTypes'
import { formatBytes } from '@/utils/format'
import { skipReasons } from '@/utils/har'
import { maskUrl } from '@/utils/secrets'

interface Props {
  result: HarImportResult
}

const props = defineProps<Props>()

const reasons = computed(() => skipReasons(props.result))
const hosts = computed(() => props.result.hosts.slice(0, 8))

const figures = computed(() => [
  { label: 'Entries',  value: props.result.entries.toLocaleString() },
  { label: 'Valid',    value: props.result.valid.toLocaleString() },
  { label: 'In scope', value: props.result.in_scope.toLocaleString() },
  { label: 'Size',     value: formatBytes(props.result.bytes) },
])
</script>

<template>
  <section class="p-harprev">
    <p v-if="result.creator?.name" class="p-harprev__from">
      From {{ result.creator.name }}{{ result.creator.version ? ` ${result.creator.version}` : '' }}
    </p>

    <dl class="p-harprev__figures">
      <div v-for="figure in figures" :key="figure.label">
        <dt>{{ figure.label }}</dt>
        <dd>{{ figure.value }}</dd>
      </div>
    </dl>

    <p v-if="result.redacted_source" class="p-harprev__note is-warn">
      This is a masked Phantom export. Its secrets are placeholders: replaying these requests sends the placeholders, not credentials.
    </p>

    <p v-if="result.truncated_bodies" class="p-harprev__note">
      {{ result.truncated_bodies.toLocaleString() }} {{ result.truncated_bodies === 1 ? 'body is' : 'bodies are' }} larger than the capture limit and will be cut, as captured traffic is.
    </p>

    <div v-if="reasons.length" class="p-harprev__block">
      <h3>Skipped {{ result.skipped.toLocaleString() }}</h3>
      <ul class="p-harprev__reasons">
        <li v-for="item in reasons" :key="item.reason"><span>{{ item.reason }}</span><b>{{ item.count }}</b></li>
      </ul>
    </div>

    <div v-if="hosts.length" class="p-harprev__block">
      <h3>Hosts</h3>
      <ul class="p-harprev__hosts">
        <li v-for="host in hosts" :key="host.host">
          <i :class="{ 'is-in': host.in_scope }" :title="host.in_scope ? 'In scope' : 'Out of scope'" />
          <span>{{ host.host }}</span>
          <b>{{ host.count.toLocaleString() }}</b>
        </li>
      </ul>
    </div>

    <div v-if="result.preview.length" class="p-harprev__block">
      <h3>First entries</h3>
      <ol class="p-harprev__rows">
        <li v-for="row in result.preview" :key="row.index">
          <span class="tok-method" :class="`tok-method-${row.method.toLowerCase()}`">{{ row.method }}</span>
          <span class="p-harprev__url" :title="maskUrl(row.url)">{{ maskUrl(row.url) }}</span>
          <span class="p-harprev__status">{{ row.status_code ?? '—' }}</span>
        </li>
      </ol>
    </div>
  </section>
</template>

<style scoped>
.p-harprev {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.p-harprev__from {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-harprev__figures {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 8px;
  margin: 0;
}

.p-harprev__figures dt {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-harprev__figures dd {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 600;
  color: var(--fg);
}

.p-harprev__note {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
  background: var(--surface-3);
}

.p-harprev__note.is-warn {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 9%, transparent);
}

.p-harprev__block h3 {
  margin: 0 0 8px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-harprev__block ul,
.p-harprev__block ol {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-harprev__reasons li,
.p-harprev__hosts li,
.p-harprev__rows li {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 26px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-harprev__reasons span,
.p-harprev__hosts span,
.p-harprev__url {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-harprev__hosts span,
.p-harprev__url {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-harprev b,
.p-harprev__status {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-harprev__hosts i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.p-harprev__hosts i.is-in {
  background: var(--ok);
}

.p-harprev__rows .tok-method {
  width: 52px;
  flex-shrink: 0;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
}

@media (max-width: 639.98px) {
  .p-harprev__figures {
    grid-template-columns: repeat(2, 1fr);
  }
}
</style>
