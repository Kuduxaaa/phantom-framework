<script setup lang="ts">
/**
 * Parts mode of the message viewer for multipart bodies: each part's form
 * name, file name, content type, size, its headers and a short masked
 * preview. Read-only; the body itself is unchanged.
 */

import type { MultipartPart } from '@/utils/viewer/multipart'
import { formatBytes } from '@/utils/viewer/bodyMeta'

interface Props {
  parts: MultipartPart[]
}

defineProps<Props>()
</script>

<template>
  <div class="p-parts p-message__scroll" role="region" aria-label="Multipart parts">
    <p v-if="!parts.length" class="p-parts__empty">No parts found for this boundary.</p>

    <article v-for="part in parts" :key="part.index" class="p-parts__part">
      <header>
        <span class="p-parts__index">#{{ part.index + 1 }}</span>
        <strong>{{ part.name ?? 'unnamed' }}</strong>
        <span v-if="part.filename" class="p-parts__file">{{ part.filename }}</span>
        <span class="p-parts__spacer" />
        <span v-if="part.contentType" class="p-parts__meta">{{ part.contentType }}</span>
        <span class="p-parts__meta">{{ formatBytes(part.size) }}</span>
      </header>

      <dl v-if="part.headers.length">
        <div v-for="header in part.headers" :key="header.name">
          <dt>{{ header.name }}</dt>
          <dd>{{ header.value }}</dd>
        </div>
      </dl>

      <pre v-if="part.preview" class="p-parts__preview">{{ part.preview }}<span v-if="part.clipped" class="p-parts__more"> …</span></pre>
    </article>
  </div>
</template>

<style scoped>
.p-parts {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px 16px;
}

.p-parts__part {
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  overflow: hidden;
}

.p-parts__part header {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  font-size: var(--t-base);
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-parts__index {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-parts__file {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-parts__spacer {
  flex: 1;
}

.p-parts__meta {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-parts dl {
  margin: 0;
  padding: 6px 12px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-parts dl div {
  display: flex;
  gap: 8px;
}

.p-parts dt {
  color: var(--fg-subtle);
}

.p-parts dd {
  margin: 0;
  color: var(--fg-muted);
  word-break: break-all;
}

.p-parts__preview {
  margin: 0;
  padding: 8px 12px 10px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg-muted);
  background: var(--bg-sunken);
}

.p-parts__more {
  color: var(--fg-faint);
}

.p-parts__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
