<script setup lang="ts">
/**
 * The site as folders and pages, growing while the scan finds it. A
 * page shows the parameters it takes, a dot for every idea about it, and
 * its answer when that is not a plain success. A folder opens and closes;
 * choosing a row narrows the requests to it.
 */

import { computed, ref } from 'vue'
import type { Hypothesis } from '@/api/researchTypes'
import PIcon from '@/components/atoms/PIcon.vue'
import { t, tn } from '@/i18n'
import { ideaTone } from '@/utils/scanMap'
import { shownState } from '@/utils/scanResearch'
import { answerTone, pageKind, siteRows, type SiteNode } from '@/utils/scanSite'

interface Props {
  tree:   SiteNode[]
  ideas:  Map<string, Hypothesis[]>
  live:   boolean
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
      <li v-for="{ node, level } in rows.slice(0, SHOWN)" :key="node.key" :class="{ 'is-at': at === node.key, 'is-picked': picked === node.key, 'is-site': level === 0 }">
        <i v-for="depth in level" :key="depth" class="p-scan-tree__guide" aria-hidden="true" />
        <button v-if="node.children.length && level" type="button" class="p-scan-tree__fold" :aria-expanded="!closed.has(node.key)" :aria-label="node.name" @click="fold(node.key)">
          <PIcon :name="closed.has(node.key) ? 'chevron-right' : 'chevron-down'" :size="12" />
        </button>
        <button type="button" class="p-scan-tree__name" :aria-pressed="picked === node.key" :title="node.page?.url ?? node.name" @click="emit('pick', node.key)">
          <PIcon :name="level === 0 ? 'globe' : node.children.length ? (closed.has(node.key) ? 'folder' : 'folder-open') : 'file'" :size="14" :class="node.children.length ? 'is-folder' : `is-${pageKind(node.name)}`" />
          <span>{{ node.name }}</span>
          <small v-if="node.page?.params.length" :title="node.page.params.join(', ')">?{{ node.page.params.join(' ') }}</small>
          <em v-if="ideas.has(node.key)" :title="tn('scans.live.ideaCount', ideas.get(node.key)!.length)">
            <i v-for="idea in ideas.get(node.key)!.slice(0, 5)" :key="idea.id" :class="`is-${ideaTone(shownState(idea, live))}`" />
          </em>
          <b v-if="node.page && answerTone(node.page.status) !== 'ok'" :class="`is-${answerTone(node.page.status)}`">{{ node.page.status }}</b>
        </button>
      </li>
    </ul>
    <p v-else>{{ t('scans.live.noPages') }}</p>
    <p v-if="rows.length > SHOWN">{{ tn('scans.live.more', rows.length - SHOWN) }}</p>
  </div>
</template>

<style scoped src="./scan-tree.css"></style>
