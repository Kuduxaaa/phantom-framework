<script setup lang="ts">
/**
 * Body metadata under the viewer toolbar, only when the headers alone do
 * not tell it: flags (truncated, binary) or image dimensions, with the
 * content type, size and decoding. Otherwise those are in the ⋯ menu.
 */

import type { BodyMeta } from '@/utils/viewer/bodyMeta'

interface Props {
  meta:        BodyMeta
  dimensions?: string | null
}

withDefaults(defineProps<Props>(), {
  dimensions: null,
})
</script>

<template>
  <div v-if="meta.flags.length || dimensions" class="p-meta" aria-label="Body details">
    <span class="p-meta__type">{{ meta.contentType }}</span>
    <span>{{ meta.size }}</span>
    <span v-if="dimensions">{{ dimensions }}</span>
    <span v-if="meta.pipeline" class="p-meta__pipeline">{{ meta.pipeline }}</span>
    <span v-for="flag in meta.flags" :key="flag" class="p-meta__flag">{{ flag }}</span>
  </div>
</template>

<style scoped>
.p-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 12px;
  padding: 4px 14px 6px;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-meta__type {
  color: var(--fg-subtle);
}

.p-meta__pipeline {
  color: var(--fg-subtle);
}

.p-meta__flag {
  padding: 0 6px;
  border-radius: var(--r-1);
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 10%, transparent);
}
</style>
