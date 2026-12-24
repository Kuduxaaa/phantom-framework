<script setup lang="ts">
/**
 * The site as folders and pages, growing while the scan finds it. A
 * page shows its answer when that is not a plain success, and how many
 * parameters it takes. A folder opens and closes; choosing a row narrows
 * the requests to it.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { t, tn } from '@/i18n'
import { answerTone, siteRows, type SiteNode } from '@/utils/scanSite'

interface Props {
  tree:   SiteNode[]
  at:     string | null
  picked: string | null
}

const props = defineProps<Props>()

const emit = defineEmits<{ pick: [key: string] }>()

const SHOWN = 500

const closed = ref<Set<string>>(new Set())

const rows = computed(() => siteRows(props.tree, closed.value))

function fold(key: string): void {
  const next = new Set(closed.value)

  if (!next.delete(key)) {
    next.add(key)
  }

  closed.value = next
}
</script>

<template>
  <div class="p-scan-tree">
    <ul v-if="rows.length">
      <li v-for="{ node, level } in rows.slice(0, SHOWN)" :key="node.key" :class="{ 'is-at': at === node.key, 'is-picked': picked === node.key }" :style="{ '--level': level }">
        <button v-if="node.children.length" type="button" class="p-scan-tree__fold" :aria-expanded="!closed.has(node.key)" :aria-label="node.name" @click="fold(node.key)">
          <PIcon :name="closed.has(node.key) ? 'chevron-right' : 'chevron-down'" :size="12" />
        </button>
        <span v-else class="p-scan-tree__fold" aria-hidden="true" />
        <button type="button" class="p-scan-tree__name" :aria-pressed="picked === node.key" :title="node.page?.url ?? node.name" @click="emit('pick', node.key)">
          <PIcon :name="level === 0 ? 'globe' : node.children.length ? 'folder' : 'file'" :size="13" />
          <span>{{ node.name }}</span>
          <small v-if="node.page?.params.length" :title="node.page.params.join(', ')">{{ tn('scans.live.inputs', node.page.params.length) }}</small>
          <b v-if="node.page && answerTone(node.page.status) !== 'ok'" :class="`is-${answerTone(node.page.status)}`">{{ node.page.status }}</b>
        </button>
      </li>
    </ul>
    <p v-else>{{ t('scans.live.noPages') }}</p>
    <p v-if="rows.length > SHOWN">{{ tn('scans.live.more', rows.length - SHOWN) }}</p>
  </div>
</template>

<style scoped>
.p-scan-tree {
  height: 100%;
  overflow: auto;
  padding: 8px;
}

.p-scan-tree ul {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-scan-tree li {
  display: flex;
  align-items: center;
  padding-left: calc(var(--level) * 14px);
  border-radius: var(--r-2);
  animation: p-scan-tree-in var(--dur-slow) var(--ease-out);
}

.p-scan-tree li:hover {
  background: var(--hover);
}

.p-scan-tree li.is-at {
  box-shadow: inset 2px 0 0 var(--accent);
}

.p-scan-tree li.is-picked {
  background: var(--active);
}

.p-scan-tree__fold {
  display: grid;
  place-items: center;
  width: 22px;
  height: 28px;
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-scan-tree__name {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
  min-width: 0;
  height: 28px;
  padding-right: 8px;
  font-size: 13px;
  text-align: left;
  color: var(--fg-muted);
}

.p-scan-tree__name:focus-visible,
.p-scan-tree__fold:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
  border-radius: var(--r-2);
}

.p-scan-tree__name > :deep(svg) {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-scan-tree__name span {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-scan-tree__name small {
  flex-shrink: 0;
  font-size: 11.5px;
  color: var(--sev-low);
}

.p-scan-tree__name b {
  margin-left: auto;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-scan-tree__name b.is-refused {
  color: var(--warn);
}

.p-scan-tree__name b.is-failed {
  color: var(--err);
}

.p-scan-tree p {
  margin: 0;
  padding: 12px;
  font-size: 13px;
  color: var(--fg-faint);
}

@keyframes p-scan-tree-in {
  from {
    opacity: 0;
    background: var(--accent-soft);
    transform: translateX(-6px);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-scan-tree li {
    animation: none;
  }
}
</style>
