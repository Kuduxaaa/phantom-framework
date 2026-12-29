<script setup lang="ts">
/**
 * One tagged object on the tag page: a leading mark, its title and a
 * mono detail line, the bookmark star and the start of its note. Rows
 * whose object is not available any more say so and are not clickable.
 * Right click (or Shift+F10) opens it, copies its link or attaches it
 * to the agent conversation (`tagObjectMenu`).
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { tagObjectMenu, type TagObjectAction, type TagObjectKind } from '@/utils/menus/tags'
import { onMenuKey } from '@/utils/menuKey'
import { noteExcerpt } from '@/utils/tagPage'

interface Props {
  kind:        TagObjectKind
  objectId:    number
  title:       string
  detail?:     string
  bookmarked:  boolean
  note:        string | null
  available?:  boolean
}

const props = withDefaults(defineProps<Props>(), {
  detail:    '',
  available: true,
})

const emit = defineEmits<{ open: [] }>()

const menu = useObjectMenu()

const items = computed(() => tagObjectMenu(props.available))

function run(action: TagObjectAction): void {
  switch (action) {
    case 'open':   emit('open'); break
    case 'link':   void menu.copyLink(props.kind, props.objectId); break
    case 'attach': menu.attach(props.kind, props.objectId, props.title); break
  }
}
</script>

<template>
  <li class="p-tag-row" :class="{ 'is-missing': !available }">
    <ContextMenu :modal="false">
      <ContextMenuTrigger as-child :disabled="!available">
        <button type="button" :disabled="!available" @click="emit('open')" @keydown="onMenuKey">
          <span class="p-tag-row__lead"><slot name="lead" /></span>

          <span class="p-tag-row__text">
            <span class="p-tag-row__title">{{ available ? title : 'No longer available' }}</span>
            <span v-if="detail" class="p-tag-row__detail">{{ detail }}</span>
            <span v-if="note" class="p-tag-row__note">{{ noteExcerpt(note) }}</span>
          </span>

          <PIcon v-if="bookmarked" name="star" :size="13" class="p-tag-row__star" />
          <PIcon v-if="available" name="external" :size="12" class="p-tag-row__go" />
        </button>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="title" @pick="run" />
    </ContextMenu>
  </li>
</template>

<style scoped>
.p-tag-row button {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto auto;
  align-items: center;
  gap: 12px;
  width: 100%;
  min-height: 44px;
  padding: 8px 10px;
  border-radius: var(--r-3);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-tag-row button:hover:not(:disabled) {
  background: var(--hover);
}

.p-tag-row__lead {
  display: inline-flex;
  min-width: 46px;
}

.p-tag-row__text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.p-tag-row__title,
.p-tag-row__detail,
.p-tag-row__note {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-tag-row__title {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-tag-row__detail {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-tag-row__note {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-tag-row__star {
  color: var(--warn);
}

.p-tag-row__go {
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease);
}

.p-tag-row button:hover .p-tag-row__go {
  opacity: 1;
}

.p-tag-row.is-missing .p-tag-row__title {
  font-style: italic;
  color: var(--fg-faint);
}
</style>
