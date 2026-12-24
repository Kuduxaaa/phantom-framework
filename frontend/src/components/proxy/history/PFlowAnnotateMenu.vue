<script setup lang="ts">
/**
 * Annotation part of the history row menu: bookmark, a Tags submenu with
 * the workspace's tags (checked when every target carries one), "New tag…"
 * and "Note…". Acts on every target, so a right click on a multi-row
 * selection tags or bookmarks all of them in one batch request.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  ContextMenuCheckboxItem,
  ContextMenuItem,
  ContextMenuShortcut,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
} from '@/components/ui/context-menu'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import type { ProxyEntry } from '@/types'
import { tagCoverage } from '@/utils/rowSelection'
import { tagHex } from '@/utils/tagColors'

interface Props {
  targets: ProxyEntry[]
}

const props = defineProps<Props>()

const emit = defineEmits<{
  note: [entry: ProxyEntry]
  tags: []
}>()

const annotations = useAnnotationsStore()
const ui = useUiStore()

const ids = computed<number[]>(() => props.targets.map((row) => row.id))
const allStarred = computed<boolean>(() => props.targets.every((row) => row.bookmarked))
const plural = computed<string>(() => (props.targets.length > 1 ? ` ${props.targets.length} requests` : ''))

function bookmark(): void {
  annotations.bookmark(ids.value, !allStarred.value).catch(ui.fail)
}

function toggleTag(tagId: number): void {
  const add = tagCoverage(props.targets, tagId) !== 'all'

  annotations.retag(ids.value, add ? [tagId] : [], add ? [] : [tagId]).catch(ui.fail)
}
</script>

<template>
  <ContextMenuItem @select="bookmark">
    <PIcon name="star" :size="14" />
    {{ allStarred ? 'Remove bookmark' : 'Bookmark' }}{{ plural }}
    <ContextMenuShortcut>B</ContextMenuShortcut>
  </ContextMenuItem>

  <ContextMenuSub>
    <ContextMenuSubTrigger>
      <PIcon name="tag" :size="14" />
      Tags{{ plural }}
    </ContextMenuSubTrigger>

    <ContextMenuSubContent class="w-56">
      <ContextMenuCheckboxItem
        v-for="tag in annotations.tags"
        :key="tag.id"
        :model-value="tagCoverage(targets, tag.id) === 'all' ? true : tagCoverage(targets, tag.id) === 'some' ? 'indeterminate' : false"
        @select.prevent="toggleTag(tag.id)"
      >
        <span class="p-annotate__dot" :style="{ background: tagHex(tag.color) }" />
        <span class="p-annotate__name">{{ tag.name }}</span>
      </ContextMenuCheckboxItem>

      <ContextMenuItem @select="emit('tags')">
        <PIcon name="plus" :size="14" />
        New tag…
        <ContextMenuShortcut>T</ContextMenuShortcut>
      </ContextMenuItem>
    </ContextMenuSubContent>
  </ContextMenuSub>

  <ContextMenuItem v-if="targets.length === 1" @select="emit('note', targets[0]!)">
    <PIcon name="note" :size="14" />
    Note…
  </ContextMenuItem>
</template>

<style scoped>
.p-annotate__dot {
  width: 8px;
  height: 8px;
  flex-shrink: 0;
  border-radius: 50%;
}

.p-annotate__name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
