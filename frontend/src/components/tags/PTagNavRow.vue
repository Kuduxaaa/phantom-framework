<script setup lang="ts">
/**
 * One tag in the Tags sidebar: colour dot, name and how many objects
 * carry it. Click opens its page; right click (or Shift+F10) opens its
 * menu (`tagMenu`): open, show in History, rename in place (F2), recolour
 * and delete, asked in the row with the number of objects it leaves
 * (Delete asks too).
 */

import { computed, nextTick, ref, toRef } from 'vue'
import { useRouter } from 'vue-router'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { Tag, TagColor } from '@/api/annotationTypes'
import { useTagEditing } from '@/composables/useTagEditing'
import { useAnnotationsStore } from '@/stores/annotations'
import { tagMenu, type TagAction } from '@/utils/menus/tags'
import { tagHex } from '@/utils/tagColors'
import { historyLink, tagPath } from '@/utils/tagPage'

interface Props {
  tag:    Tag
  active: boolean
}

const props = defineProps<Props>()

const router = useRouter()
const annotations = useAnnotationsStore()

const field = ref<HTMLInputElement | null>(null)
const root = ref<HTMLElement | null>(null)

const { renaming, name, confirming, busy, startRename, rename, recolor, remove } = useTagEditing(toRef(props, 'tag'), field)

const items = computed(() => tagMenu(props.tag))

const confirmText = computed<string>(() => {
  const count = props.tag.count

  return count ? `Delete ${props.tag.name}? Removes it from ${count.toLocaleString()} ${count === 1 ? 'object' : 'objects'}.` : `Delete ${props.tag.name}? Not used anywhere.`
})

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('.p-nav-row')?.focus())
}

async function finishRename(): Promise<void> {
  await rename()

  if (!renaming.value) {
    refocus()
  }
}

function cancelRename(): void {
  renaming.value = false
  refocus()
}

async function deleteTag(): Promise<void> {
  const wasActive = props.active
  const id = props.tag.id

  if (await remove()) {
    const next = annotations.tags.find((tag) => tag.id !== id)

    if (wasActive) {
      void router.push(next ? tagPath(next.id) : '/proxy')
    }
  } else {
    confirming.value = false
    refocus()
  }
}

function run(action: TagAction): void {
  if (action.startsWith('color:')) {
    void recolor(action.slice('color:'.length) as TagColor)

    return
  }

  switch (action) {
    case 'open':    void router.push(tagPath(props.tag.id)); break
    case 'history': void router.push(historyLink(props.tag.id)); break
    case 'rename':  startRename(); break
    case 'delete':  confirming.value = true; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'F2') {
    event.preventDefault()
    startRename()
  } else if (event.key === 'Delete') {
    event.preventDefault()
    confirming.value = true
  }
}

function keep(): void {
  confirming.value = false
  refocus()
}
</script>

<template>
  <div ref="root">
    <input
      v-if="renaming"
      ref="field"
      v-model="name"
      class="p-tag-nav__rename"
      maxlength="48"
      spellcheck="false"
      :aria-label="`Rename ${tag.name}`"
      @keydown.enter.prevent="finishRename"
      @keydown.esc.stop.prevent="cancelRename"
      @blur="finishRename"
    />

    <PRowConfirm v-else-if="confirming" :message="confirmText" :busy="busy" @keep="keep" @confirm="deleteTag" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <PNavRow :active="active" :label="tag.name" :sub="`${tag.count.toLocaleString()} tagged`" @click="router.push(tagPath(tag.id))" @keydown="onKey">
          <template #leading>
            <span class="p-tag-nav__dot" :style="{ background: tagHex(tag.color) }" />
          </template>
        </PNavRow>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="tag.name" @pick="run" />
    </ContextMenu>
  </div>
</template>

<style scoped>
.p-tag-nav__dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.p-tag-nav__rename {
  width: 100%;
  height: 32px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  font-size: var(--t-base);
  color: var(--fg);
}
</style>
