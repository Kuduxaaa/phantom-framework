<script setup lang="ts">
/**
 * Tags and note of the selected request, under its summary; nothing when
 * it has neither.
 *
 * Tags show as chips that can be removed in place; "Tag" opens the tag
 * popover (also opened by `T`, bound through `tagsOpen`). The note is a
 * plain Markdown field that saves itself shortly after typing stops, up
 * to 4,000 characters; `noteFocus` changes when "Note…" is chosen in a
 * menu, which opens and focuses it.
 */

import { computed, nextTick, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagChip from '@/components/annotations/PTagChip.vue'
import PTagPopover from '@/components/annotations/PTagPopover.vue'
import PFlowNote from './PFlowNote.vue'
import { useNoteDraft } from '@/composables/useNoteDraft'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import type { ProxyEntry } from '@/types'
import { tagPath } from '@/utils/tagPage'

interface Props {
  request:   ProxyEntry
  note:      string | null | undefined
  loaded:    boolean
  noteFocus: number
}

const props = defineProps<Props>()

const tagsOpen = defineModel<boolean>('tagsOpen', { default: false })

const annotations = useAnnotationsStore()
const router = useRouter()
const ui = useUiStore()

const field = ref<InstanceType<typeof PFlowNote> | null>(null)
const writing = ref<boolean>(false)

const flowId = computed<number | null>(() => (props.loaded ? props.request.id : null))
const stored = computed(() => props.note)

const { draft, state, edit } = useNoteDraft(flowId, stored)

const tags = computed(() => props.request.tag_ids.map((id) => annotations.tagById.get(id)).filter((tag) => tag !== undefined))
const showNote = computed<boolean>(() => writing.value || Boolean(draft.value))

watch(() => props.request.id, () => (writing.value = false))

watch(
  () => props.noteFocus,
  async () => {
    writing.value = true
    await nextTick()
    field.value?.focus()
  },
)

function removeTag(id: number): void {
  annotations.retag([props.request.id], [], [id]).catch(ui.fail)
}

/**
 * Open the tag's page, unless the click was on the chip's remove button.
 */
function openTag(event: Event, id: number): void {
  if (!(event.target as HTMLElement).closest('button')) {
    void router.push(tagPath(id))
  }
}
</script>

<template>
  <section v-if="tags.length || tagsOpen || showNote" class="p-annot">
    <div v-if="tags.length || tagsOpen" class="p-annot__row">
      <TransitionGroup name="p-annot__tag" tag="div" class="p-annot__tags">
        <span
          v-for="tag in tags"
          :key="tag!.id"
          role="link"
          tabindex="0"
          class="p-annot__chip"
          :title="`${tag!.count.toLocaleString()} tagged · everything with this tag`"
          @click="openTag($event, tag!.id)"
          @keydown.enter="openTag($event, tag!.id)"
        >
          <PTagChip :name="tag!.name" :color="tag!.color" removable @remove="removeTag(tag!.id)" />
        </span>
      </TransitionGroup>

      <PTagPopover v-model:open="tagsOpen" :targets="[request]">
        <button type="button" class="p-annot__add" title="Tags (T)">
          <PIcon name="tag" :size="12" />
          {{ tags.length ? '' : 'Tag' }}
        </button>
      </PTagPopover>
    </div>

    <PFlowNote v-if="showNote" ref="field" :draft="draft" :state="state" @edit="edit" @leave="writing = false" />
  </section>
</template>

<style scoped>
.p-annot__chip {
  display: inline-flex;
  border-radius: var(--r-2);
  cursor: pointer;
}

.p-annot__chip:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-annot {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 0 18px 12px;
}

.p-annot__row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  min-height: 26px;
}

.p-annot__tags {
  display: contents;
}

.p-annot__add {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-faint);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-annot__add:hover:not(:disabled),
.p-annot__add[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-annot__tag-enter-from,
.p-annot__tag-leave-to {
  opacity: 0;
  transform: scale(0.9);
}

.p-annot__tag-leave-active {
  transition: opacity var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease);
}
</style>
