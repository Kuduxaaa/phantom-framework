<script setup lang="ts">
/**
 * One tag in the tag manager: its colour (a palette swatch row on
 * click), its name (renamed in place, Enter saves, Escape cancels), how
 * many objects carry it, and delete with an in-place confirmation that
 * says what it removes. The arrow opens the tag's page.
 */

import { ref, toRef } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagDeleteConfirm from './PTagDeleteConfirm.vue'
import PTagPalette from './PTagPalette.vue'
import type { Tag } from '@/api/annotationTypes'
import { useTagEditing } from '@/composables/useTagEditing'
import { useUiStore } from '@/stores/ui'
import { tagHex } from '@/utils/tagColors'
import { tagPath } from '@/utils/tagPage'

interface Props {
  tag: Tag
}

const props = defineProps<Props>()

const ui = useUiStore()
const router = useRouter()

const field = ref<HTMLInputElement | null>(null)

const { renaming, name, picking, confirming, busy, startRename, rename, recolor, remove } = useTagEditing(toRef(props, 'tag'), field)

function open(): void {
  ui.close()
  void router.push(tagPath(props.tag.id))
}
</script>

<template>
  <li class="p-tagrow" :class="{ 'is-confirming': confirming }">
    <div class="p-tagrow__main">
      <button type="button" class="p-tagrow__swatch" :style="{ background: tagHex(tag.color) }" :aria-label="`Colour of ${tag.name}`" @click="picking = !picking" />

      <input
        v-if="renaming"
        ref="field"
        v-model="name"
        class="p-tagrow__input"
        maxlength="48"
        spellcheck="false"
        :aria-label="`Rename ${tag.name}`"
        @keydown.enter.prevent="rename"
        @keydown.esc.stop.prevent="renaming = false"
        @blur="rename"
      />
      <button v-else type="button" class="p-tagrow__name" title="Rename" @click="startRename">{{ tag.name }}</button>

      <span class="p-tagrow__count">{{ tag.count.toLocaleString() }}</span>

      <button type="button" class="p-tagrow__open" :aria-label="`Open ${tag.name}`" title="Everything with this tag" @click="open">
        <PIcon name="external" :size="12" />
      </button>

      <button v-if="!confirming" type="button" class="p-tagrow__delete" :aria-label="`Delete ${tag.name}`" :disabled="busy" @click="confirming = true">
        <PIcon name="close" :size="12" />
      </button>
    </div>

    <PTagPalette v-if="picking" class="p-tagrow__palette" :current="tag.color" :label="`Colour of ${tag.name}`" @pick="recolor" />

    <PTagDeleteConfirm v-if="confirming" :count="tag.count" :busy="busy" @keep="confirming = false" @remove="remove" />
  </li>
</template>

<style scoped>
.p-tagrow {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 6px 8px;
  border-radius: var(--r-2);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-tagrow:hover,
.p-tagrow.is-confirming {
  background: var(--hover);
}

.p-tagrow__main {
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-tagrow__swatch {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
  border-radius: 50%;
  box-shadow: 0 0 0 3px var(--surface-2);
  position: relative;
}

.p-tagrow__swatch::after {
  content: '';
  position: absolute;
  inset: -5px -5px;
}

.p-tagrow__name,
.p-tagrow__input {
  flex: 1;
  min-width: 0;
  height: 26px;
  padding: 0 6px;
  border-radius: var(--r-1);
  font-size: var(--t-base);
  text-align: left;
  color: var(--fg);
}

.p-tagrow__name:hover {
  background: var(--surface-3);
}

.p-tagrow__input {
  border: 0;
  outline: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-tagrow__count {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-tagrow__delete,
.p-tagrow__open {
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-tagrow:hover .p-tagrow__delete,
.p-tagrow:hover .p-tagrow__open,
.p-tagrow__delete:focus-visible,
.p-tagrow__open:focus-visible {
  opacity: 1;
}

.p-tagrow__delete:hover {
  color: var(--err);
}

.p-tagrow__open:hover {
  color: var(--fg);
}

.p-tagrow__palette {
  padding-left: 24px;
}
</style>
